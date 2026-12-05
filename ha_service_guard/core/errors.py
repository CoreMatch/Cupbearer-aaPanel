from __future__ import annotations

CODE_OK = "ok"
CODE_ALREADY_CURRENT = "already_current"
CODE_NOT_FOUND = "not_found"
CODE_PID_MISSING_RECONCILED = "pid_missing_reconciled"
CODE_PID_AMBIGUOUS = "pid_ambiguous"
CODE_PID_MISMATCH = "pid_mismatch"
CODE_STOP_TIMEOUT = "stop_timeout"
CODE_START_FAILED = "start_failed"
CODE_EXE_MISMATCH = "exe_mismatch"
CODE_HASH_MISMATCH = "hash_mismatch"
CODE_PORT_NOT_OWNED = "port_not_owned"
CODE_HEALTH_FAILED = "health_failed"
CODE_LOCKED = "locked"
CODE_INCOMPATIBLE = "incompatible"
CODE_INVALID_REQUEST = "invalid_request"

ALL_CODES = (
    CODE_OK,
    CODE_ALREADY_CURRENT,
    CODE_NOT_FOUND,
    CODE_PID_MISSING_RECONCILED,
    CODE_PID_AMBIGUOUS,
    CODE_PID_MISMATCH,
    CODE_STOP_TIMEOUT,
    CODE_START_FAILED,
    CODE_EXE_MISMATCH,
    CODE_HASH_MISMATCH,
    CODE_PORT_NOT_OWNED,
    CODE_HEALTH_FAILED,
    CODE_LOCKED,
    CODE_INCOMPATIBLE,
    CODE_INVALID_REQUEST,
)


class GuardError(Exception):
    """带失败码的受控错误；编排层会把它转成可信失败结果。"""

    def __init__(self, code: str, message: str, detail=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail

    def to_dict(self) -> dict:
        data = {"code": self.code, "message": self.message}
        if self.detail is not None:
            data["detail"] = self.detail
        return data
