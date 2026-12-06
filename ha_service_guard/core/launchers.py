from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
from typing import List, Optional

from .config import parse_env_file
from .errors import CODE_EXE_MISMATCH, CODE_INCOMPATIBLE, CODE_INVALID_REQUEST, CODE_START_FAILED, GuardError
from .models import ProjectConfig

_FORBIDDEN_SHELL = ("\n", "\r", ";", "|", "&", ">", "<", "`", "$(")


def _reject_shell_meta(command: str) -> None:
    for token in _FORBIDDEN_SHELL:
        if token in command:
            raise GuardError(
                CODE_INVALID_REQUEST,
                "project_cmd 含有 shell 运算符，插件拒绝执行",
                detail={"token": token},
            )


def write_pid_file(path: str, pid: int) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".pid-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(str(int(pid)))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class NativeLauncher:
    """不依赖面板内部启动逻辑的备用启动器；按 project_cmd 直接 exec。"""

    def start(self, project: ProjectConfig) -> int:
        command = (project.cmd or project.exe or "").strip()
        if not command:
            raise GuardError(CODE_INVALID_REQUEST, "project_cmd 为空")
        _reject_shell_meta(command)
        argv = shlex.split(command)
        if not argv:
            raise GuardError(CODE_INVALID_REQUEST, "project_cmd 解析为空")

        first = argv[0]
        if not os.path.isabs(first):
            first = os.path.join(project.path or "", first)
        first_real = os.path.realpath(first)
        if first_real != os.path.realpath(project.exe):
            raise GuardError(
                CODE_EXE_MISMATCH,
                "project_cmd 的首个可执行文件与 project_exe 不一致",
                detail={"cmd_first": first, "project_exe": project.exe},
            )
        argv[0] = first

        env = os.environ.copy()
        env.update(parse_env_file(project.env_file))
        env.update({str(k): str(v) for k, v in (project.env or {}).items()})

        cwd = project.path or None
        if cwd and not os.path.isdir(cwd):
            raise GuardError(CODE_START_FAILED, "项目工作目录不存在", detail={"path": cwd})

        log_handle = subprocess.DEVNULL
        try:
            if project.log_file:
                os.makedirs(os.path.dirname(os.path.abspath(project.log_file)), mode=0o755, exist_ok=True)
                log_handle = open(project.log_file, "ab", buffering=0)
            cmd: List[str] = list(argv)
            if os.geteuid() == 0 and project.run_user not in ("", "root", "0"):
                runuser = shutil.which("runuser")
                if not runuser:
                    raise GuardError(CODE_START_FAILED, "找不到 runuser，无法降权启动")
                cmd = [runuser, "-u", project.run_user, "--"] + cmd
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
            write_pid_file(project.pid_file or "", proc.pid)
            return proc.pid
        except GuardError:
            raise
        except Exception as exc:  # noqa: BLE001 - 启动失败要返回可信失败
            raise GuardError(CODE_START_FAILED, "启动进程失败: {}".format(exc))
        finally:
            if project.log_file:
                try:
                    log_handle.close()
                except Exception:
                    pass


class PanelLauncher:
    """复用面板 goModel.start_project，让面板 pid 文件/状态保持一致。"""

    @staticmethod
    def _dependencies():
        try:
            import public  # type: ignore

            try:
                from projectModel.goModel import main as go_model_main  # type: ignore
            except ImportError:
                # 面板 8.x：模型改名到 projectModelV2 包
                from projectModelV2.goModel import main as go_model_main  # type: ignore

            if not callable(getattr(go_model_main, "start_project", None)) or not callable(getattr(public, "dict_obj", None)):
                raise AttributeError("start_project 或 public.dict_obj 不可用")
        except Exception as exc:  # noqa: BLE001
            raise GuardError(
                CODE_INCOMPATIBLE,
                "无法加载面板 goModel: {}".format(exc),
            )
        return public, go_model_main

    @staticmethod
    def _succeeded(result) -> bool:
        """面板 7.x 返回 status 布尔，8.x 返回 status 整数（0=成功）。"""
        if not isinstance(result, dict):
            return False
        status = result.get("status")
        if isinstance(status, bool):
            return status
        if isinstance(status, int):
            return status == 0
        return False

    @staticmethod
    def _failure_message(result) -> str:
        if not isinstance(result, dict):
            return str(result)
        message = result.get("msg") or result.get("error_msg") or result.get("message")
        if isinstance(message, dict):
            message = message.get("result") or message
        return str(message)

    def validate(self) -> None:
        self._dependencies()

    def start(self, project: ProjectConfig) -> Optional[int]:
        public, go_model_main = self._dependencies()
        try:
            model = go_model_main()
            args = public.dict_obj()
            args.project_name = project.name
            result = model.start_project(args)
        except Exception as exc:  # noqa: BLE001
            raise GuardError(CODE_START_FAILED, "面板 start_project 异常: {}".format(exc))
        if not self._succeeded(result):
            raise GuardError(CODE_START_FAILED, "面板 start_project 失败: {}".format(self._failure_message(result)))
        return None


class CallableLauncher:
    """测试/扩展用启动器。"""

    def __init__(self, func):
        self.func = func
        self.calls = 0

    def start(self, project: ProjectConfig):
        self.calls += 1
        return self.func(project)
