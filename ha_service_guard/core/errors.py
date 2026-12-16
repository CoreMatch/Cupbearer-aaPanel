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

# 静态站点 typed 操作错误码（契约 error-codes.md site_* 族）。
CODE_SITE_NOT_FOUND = "site_not_found"
CODE_SITE_CAPABILITY_UNSUPPORTED = "site_capability_unsupported"
CODE_SITE_OWNERSHIP_CONFLICT = "site_ownership_conflict"
CODE_SITE_DOMAIN_CONFLICT = "site_domain_conflict"
CODE_SITE_POLICY_DENIED = "site_policy_denied"
CODE_SITE_APPROVAL_REQUIRED = "site_approval_required"
CODE_SITE_TLS_INVALID = "site_tls_invalid"
CODE_SITE_VERIFY_FAILED = "site_verify_failed"
CODE_SITE_RECOVERY_FAILED = "site_recovery_failed"
CODE_SITE_REMOVAL_UNSAFE = "site_removal_unsafe"
CODE_SITE_PRODUCER_CONFLICT = "site_producer_conflict"
CODE_SITE_BUSY = "site_busy"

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
    CODE_SITE_NOT_FOUND,
    CODE_SITE_CAPABILITY_UNSUPPORTED,
    CODE_SITE_OWNERSHIP_CONFLICT,
    CODE_SITE_DOMAIN_CONFLICT,
    CODE_SITE_POLICY_DENIED,
    CODE_SITE_APPROVAL_REQUIRED,
    CODE_SITE_TLS_INVALID,
    CODE_SITE_VERIFY_FAILED,
    CODE_SITE_RECOVERY_FAILED,
    CODE_SITE_REMOVAL_UNSAFE,
    CODE_SITE_PRODUCER_CONFLICT,
    CODE_SITE_BUSY,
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
