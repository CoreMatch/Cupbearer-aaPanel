from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from urllib.parse import urlsplit

from . import apache, site_caps, web
from .auth import AUTH_SKEW_SECONDS, NonceStore
from .config import atomic_write_json, params_hash, safe_name
from .errors import (
    CODE_INCOMPATIBLE,
    CODE_INVALID_REQUEST,
    CODE_LOCKED,
    CODE_SITE_APPROVAL_REQUIRED,
    CODE_SITE_BUSY,
    CODE_SITE_CAPABILITY_UNSUPPORTED,
    CODE_SITE_DOMAIN_CONFLICT,
    CODE_SITE_NOT_FOUND,
    CODE_SITE_OWNERSHIP_CONFLICT,
    CODE_SITE_POLICY_DENIED,
    CODE_SITE_PRODUCER_CONFLICT,
    CODE_SITE_RECOVERY_FAILED,
    CODE_SITE_REMOVAL_UNSAFE,
    CODE_SITE_TLS_INVALID,
    CODE_SITE_VERIFY_FAILED,
    GuardError,
)
from .launchers import PanelLauncher
from .lock import ProjectLock
from .results import ResultCache
from .web import PanelWeb, certificate_covers, domain_name

MUTATIONS = ("site-create", "site-bind", "site-configure", "site-cert", "site-restore", "site-remove")
DEFAULT_DOC = Path(site_caps.PLUGIN_ROOT) / "data" / "defaultDoc.html"
_STEP_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_NONCE_RE = re.compile(r"[A-Za-z0-9_.:-]{8,128}")


def canonical_payload(payload):
    body = {key: value for key, value in payload.items() if key not in ("ts", "nonce", "signature")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_request(secret, op, ts, nonce, payload):
    message = "{}\n{}\n{}\n{}".format(op, ts, nonce, canonical_payload(payload))
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            value = json.load(fh)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _step_ok(step_id):
    if not isinstance(step_id, str) or not _STEP_RE.fullmatch(step_id):
        raise GuardError(CODE_INVALID_REQUEST, "无效的 step_id")
    return step_id


def _succeeded(result):
    if not isinstance(result, dict):
        return False
    # 宝塔/aaPanel AddSite 只返回 {"siteStatus": true, "siteId": N}，没有 status/msg 键
    if result.get("status") is True or result.get("siteStatus") is True:
        return True
    # 宝塔 AddDomain 成功时返回 {"domains":[{"name":..,"status":true,"msg":"添加成功"}],
    # "not_ssl":[..],"tip":..}，没有顶层 status；逐域判定，全部成功才算成功。
    domains = result.get("domains")
    if isinstance(domains, list) and domains and "status" not in result:
        return all(isinstance(d, dict) and d.get("status") is True for d in domains)
    return PanelLauncher._succeeded(result)


def _message(result):
    if isinstance(result, dict):
        msg = result.get("msg") or result.get("message") or ""
        # aaPanel v2 public.return_message 把文案包在 message.result 里
        if isinstance(msg, dict):
            msg = msg.get("result") or ""
        # 宝塔 AddDomain 失败时文案在 domains[].msg
        if not msg and isinstance(result.get("domains"), list):
            msg = "; ".join(
                str(d.get("msg")) for d in result["domains"]
                if isinstance(d, dict) and d.get("status") is not True and d.get("msg")
            )
        return str(msg)[:200]
    return ""


def _default_doc_digest():
    try:
        return hashlib.sha256(DEFAULT_DOC.read_bytes().strip()).hexdigest()
    except OSError:
        return ""


class SiteOps:
    """Apache 静态站点 typed 操作：签名 stdin 请求 + 能力门控 + 幂等 + 可恢复。"""

    def __init__(self, config, provider, *, panel_root=site_caps.DEFAULT_PANEL_ROOT,
                 apachectl=site_caps.DEFAULT_APACHECTL, runner=subprocess.run,
                 proof_path=site_caps.DEFAULT_PROOF_PATH, panel_build="", plugin_revision="",
                 probe=None, service_reload=None, now=None):
        self.config = config
        self.provider = provider
        self.panel_root = panel_root
        self.proof_path = proof_path
        self.panel_build = str(panel_build)
        self.plugin_revision = str(plugin_revision)
        self.runner = runner
        self.probe = probe
        self.now = now
        self.web = PanelWeb(config, provider)
        self.control = apache.ApacheControl(apachectl, runner=runner, service_reload=service_reload)

    # ---- 请求入口：认证 → 能力门控 → blocked/journal → replay → 全局锁 ----

    def run(self, op, payload):
        if op not in site_caps.SITE_ACTIONS:
            raise GuardError(CODE_INVALID_REQUEST, "未知的站点操作")
        if not isinstance(payload, dict):
            raise GuardError(CODE_INVALID_REQUEST, "请求必须是 JSON 对象")
        self._authenticate(op, payload)
        state = self._caps()["actions"][op]
        if not state["enabled"]:
            raise GuardError(CODE_SITE_CAPABILITY_UNSUPPORTED, "站点操作未启用: " + op,
                             detail={"reason": state["reason"]})
        site_id = payload.get("site_id")
        if site_id is not None:
            apache.valid_site_id(site_id)
            blocked = self._blocked_path(site_id)
            if os.path.exists(blocked) and op != "site-restore":
                raise GuardError(CODE_SITE_BUSY, "站点存在未恢复的失败，必须先 site-restore",
                                 detail=_read_json(blocked))
            if op not in ("site-inspect", "site-restore") and self._journal_pending(site_id):
                raise GuardError(CODE_SITE_BUSY, "站点存在悬置 intent，必须先 site-inspect")
        if op in MUTATIONS:
            return self._mutate(op, payload)
        try:
            with ProjectLock(self._lock_path()):
                return self._dispatch(op, payload)
        except GuardError as exc:
            if exc.code == CODE_LOCKED:
                raise GuardError(CODE_SITE_BUSY, "站点操作正在被其他请求占用") from None
            raise

    def _authenticate(self, op, payload):
        if not self.config.secret:
            raise GuardError(CODE_INCOMPATIBLE, "插件密钥未配置")
        ts_raw, nonce, signature = payload.get("ts"), payload.get("nonce"), payload.get("signature")
        if not isinstance(ts_raw, (int, str)) or not isinstance(nonce, str) or not isinstance(signature, str):
            raise GuardError(CODE_INVALID_REQUEST, "缺少 HMAC 认证字段")
        try:
            ts_int = int(ts_raw)
        except (TypeError, ValueError):
            raise GuardError(CODE_INVALID_REQUEST, "时间戳非法") from None
        current = time.time() if self.now is None else self.now
        if abs(current - ts_int) > AUTH_SKEW_SECONDS:
            raise GuardError(CODE_INVALID_REQUEST, "时间戳超出允许窗口")
        if not _NONCE_RE.fullmatch(nonce):
            raise GuardError(CODE_INVALID_REQUEST, "nonce 非法")
        expected = sign_request(self.config.secret, op, str(ts_raw), nonce, payload)
        if not hmac.compare_digest(expected, signature):
            raise GuardError(CODE_INVALID_REQUEST, "签名不匹配")
        if not NonceStore(self.config.nonce_dir, self.config.nonce_ttl_seconds).check_and_store(nonce, now=current):
            raise GuardError(CODE_INVALID_REQUEST, "nonce 重放")

    def _caps(self):
        return site_caps.capabilities(
            panel_root=self.panel_root, panel_build=self.panel_build,
            plugin_revision=self.plugin_revision, apachectl=self.control.apachectl,
            proof_path=self.proof_path, runner=self.runner,
        )

    def _mutate(self, op, payload):
        execution_id = payload.get("execution_id")
        step_id = _step_ok(payload.get("step_id"))
        if not isinstance(execution_id, str) or not execution_id:
            raise GuardError(CODE_SITE_APPROVAL_REQUIRED, "mutation 必须携带 execution_id")
        key = execution_id + ":" + step_id
        digest = params_hash({"op": op, "payload": canonical_payload(payload)})
        cache = ResultCache(os.path.join(self.config.run_dir, "site_results"))
        replayed = cache.get(key, digest)
        if replayed is not None:
            return {**replayed, "replayed": True}
        try:
            with ProjectLock(self._lock_path()):
                result = self._dispatch(op, payload)
        except GuardError as exc:
            if exc.code == CODE_LOCKED:
                raise GuardError(CODE_SITE_BUSY, "站点操作正在被其他请求占用") from None
            raise
        cache.put(key, digest, result)
        return result

    def _dispatch(self, op, payload):
        handler = getattr(self, "_" + op.replace("-", "_"))
        return handler(payload)

    # ---- 路径与持久状态 ----

    def _lock_path(self):
        return os.path.join(self.config.lock_dir, ".web.lock")

    def _record_path(self, site_id):
        return os.path.join(self.config.run_dir, "sites", safe_name(site_id) + ".json")

    def _retired_path(self, site_id):
        return os.path.join(self.config.run_dir, "sites", safe_name(site_id) + ".retired.json")

    def _journal_dir(self, site_id):
        return os.path.join(self.config.run_dir, "site_journal", safe_name(site_id))

    def _site_state_path(self, site_id):
        return os.path.join(self.config.run_dir, "site_journal", "site-" + safe_name(site_id) + ".json")

    def _blocked_path(self, site_id):
        return os.path.join(self.config.run_dir, "site_journal", "blocked-" + safe_name(site_id) + ".json")

    def _recovery_dir(self, payload):
        return os.path.join(self.config.run_dir, "recovery",
                            safe_name(str(payload.get("execution_id") or "manual")),
                            safe_name(str(payload.get("step_id") or "step")))

    def _record(self, site_id):
        record = _read_json(self._record_path(site_id))
        if record is None:
            raise GuardError(CODE_SITE_NOT_FOUND, "站点未由 Cupbearer 登记: " + str(site_id))
        return record

    def _journal_pending(self, site_id):
        directory = self._journal_dir(site_id)
        if not os.path.isdir(directory):
            return None
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".intent.json"):
                continue
            intent = _read_json(os.path.join(directory, name)) or {}
            done = os.path.join(directory, name.replace(".intent.json", ".done.json"))
            if not os.path.exists(done):
                return {"key": name[:-len(".intent.json")], "intent": intent}
        return None

    def _intent_begin(self, site_id, key, op, payload):
        directory = self._journal_dir(site_id)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        atomic_write_json(os.path.join(directory, key + ".intent.json"),
                          {"op": op, "site_id": site_id, "ts": time.time()})
        atomic_write_json(self._site_state_path(site_id), {"site_id": site_id, "pending": key, "op": op})

    def _intent_done(self, site_id, key, outcome):
        directory = self._journal_dir(site_id)
        atomic_write_json(os.path.join(directory, key + ".done.json"), {"outcome": outcome})
        atomic_write_json(self._site_state_path(site_id), {"site_id": site_id, "pending": None})
        if outcome == "rolled_back":
            for suffix in (".intent.json", ".done.json"):
                try:
                    os.unlink(os.path.join(directory, key + suffix))
                except OSError:
                    pass

    def _write_blocked(self, site_id, op, detail):
        atomic_write_json(self._blocked_path(site_id), {"site_id": site_id, "op": op, "detail": detail})

    def _clear_blocked(self, site_id):
        try:
            os.unlink(self._blocked_path(site_id))
        except OSError:
            pass

    # ---- 面板行 / vhost 读取 ----

    def _site_rows(self, name):
        return [row for row in self.provider._rows() if row.get("name") == name]

    def _owned_row(self, name, root):
        rows = self._site_rows(name)
        marker = self.web.lifecycle._marker(name, root)
        for row in rows:
            if not hmac.compare_digest(str(row.get("ps", "")), marker):
                raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "同名站点未由 Cupbearer 管理: " + name)
        if len(rows) > 1:
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "面板站点不唯一: " + name)
        return rows[0] if rows else None

    def _domains_for(self, panel_id):
        return sorted({row["name"] for row in self.web._domain_rows() if int(row["pid"]) == int(panel_id)})

    def _conf_path(self, panel_name):
        return os.path.join(self.panel_root, "vhost", "apache", panel_name + ".conf")

    def _read_conf(self, panel_name):
        try:
            with open(self._conf_path(panel_name), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            raise GuardError(CODE_SITE_NOT_FOUND, "站点缺少 Apache vhost 配置: " + panel_name) from None

    def _write_conf(self, panel_name, text):
        path = self._conf_path(panel_name)
        if os.path.islink(path):
            raise GuardError(CODE_INCOMPATIBLE, "站点 vhost 配置是符号链接: " + panel_name)
        directory = os.path.dirname(path)
        os.makedirs(directory, mode=0o755, exist_ok=True)
        tmp = path + ".ha-tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)

    def _strip_panel_php(self, panel_name):
        """面板构造器每次生成 conf 都注入 php-cgi-00 处理块；静态站点剥除后回写。"""
        text = self._read_conf(panel_name)
        stripped = apache.strip_panel_php(text)
        if stripped != text:
            self._write_conf(panel_name, stripped)
        return stripped

    def _require_static(self, record, row):
        if str(row.get("project_type", "")).lower() in ("go", "golang"):
            raise GuardError(CODE_SITE_POLICY_DENIED, "Go 项目请使用项目生命周期命令: " + record["panel_name"])

    def _current(self, site_id):
        record = self._record(site_id)
        rows = self._site_rows(record["panel_name"])
        row = next((r for r in rows if int(r["id"]) == int(record["panel_id"])), None)
        if row is None:
            raise GuardError(CODE_SITE_NOT_FOUND, "面板站点登记已不存在: " + record["panel_name"])
        if len(rows) > 1 or str(row.get("path")) != record["root"]:
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "面板站点登记已变更: " + record["panel_name"])
        self._require_static(record, row)
        return record, row

    # ---- 备份 / 恢复原语（recovery 目录 0700，文件 0600）----

    def _backup_files(self, directory, paths):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        files = []
        for index, path in enumerate(paths):
            path = str(path)
            if os.path.islink(path):
                raise GuardError(CODE_INCOMPATIBLE, "拒绝备份符号链接: " + path)
            entry = {"orig": path, "saved": None, "sha256": None}
            if os.path.isfile(path):
                saved = os.path.join(directory, str(index))
                shutil.copy2(path, saved)
                os.chmod(saved, 0o600)
                with open(path, "rb") as fh:
                    entry.update(saved=saved, sha256=hashlib.sha256(fh.read()).hexdigest())
            files.append(entry)
        return files

    def _write_manifest(self, directory, site_id, panel_name, files):
        atomic_write_json(os.path.join(directory, "manifest.json"),
                          {"site_id": site_id, "panel_name": panel_name, "files": files})

    @staticmethod
    def _restore_files(files):
        for entry in files:
            orig = entry["orig"]
            if entry.get("saved"):
                shutil.copy2(entry["saved"], orig)
            elif os.path.exists(orig):
                os.unlink(orig)

    def _conf_change(self, site_id, panel_name, payload, key, new_text, verify=None):
        """备份 → 写入 → configtest → reload；任何失败都还原备份。"""
        directory = self._recovery_dir(payload)
        files = self._backup_files(directory, [self._conf_path(panel_name)])
        self._write_manifest(directory, site_id, panel_name, files)
        self._intent_begin(site_id, key, payload["_op"], payload)
        try:
            self._write_conf(panel_name, new_text)
            self.control.configtest()
            if verify is not None:
                verify()
            mode = self.control.reload()
        except Exception as exc:
            detail = apache.bounded_diagnostic(str(exc))
            try:
                self._restore_files(files)
                self.control.configtest()
                self.control.reload()
            except Exception as exc2:  # noqa: BLE001
                self._write_blocked(site_id, payload["_op"],
                                    {"stage": "rollback", "error": apache.bounded_diagnostic(str(exc2))})
                raise GuardError(CODE_SITE_RECOVERY_FAILED, "配置回滚失败，站点已 blocked",
                                 detail={"error": detail}) from None
            self._intent_done(site_id, key, "rolled_back")
            if isinstance(exc, GuardError):
                raise
            raise GuardError(CODE_INCOMPATIBLE, "站点配置变更失败，已还原", detail=detail) from None
        self._intent_done(site_id, key, "done")
        return {"backup_dir": directory, "reload": mode}

    # ---- site-inspect：纯只读 ----

    def _site_inspect(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        record = _read_json(self._record_path(site_id))
        data = {"site_id": site_id, "registered": record is not None, "record": record,
                "retired": _read_json(self._retired_path(site_id)),
                "pending_intent": self._journal_pending(site_id),
                "blocked": _read_json(self._blocked_path(site_id)),
                "panel": None, "vhosts": [], "unmanaged_conflicts": [], "capabilities": self._caps()}
        if record is None:
            return data
        rows = self._site_rows(record["panel_name"])
        row = next((r for r in rows if int(r["id"]) == int(record["panel_id"])), None)
        if row is not None:
            data["panel"] = {"panel_id": int(row["id"]), "panel_name": row["name"],
                             "docroot": str(row.get("path", "")), "domains": self._domains_for(row["id"])}
        try:
            text = self._read_conf(record["panel_name"])
        except GuardError:
            return data
        data["vhosts"] = apache.parse_vhosts(text)
        data["unmanaged_conflicts"] = apache.unmanaged_conflicts(text, site_id)
        data["owned_block"] = apache.has_owned_block(text, site_id)
        return data

    # ---- site-create ----

    def _site_create(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        if _read_json(self._retired_path(site_id)):
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "站点 ID 已退役，请换新 ID: " + site_id)
        domain = domain_name(payload.get("domain"))
        root_raw = payload.get("root")
        if not isinstance(root_raw, str) or not re.fullmatch(r"/[A-Za-z0-9_/+.\-]+", root_raw) or ".." in root_raw:
            raise GuardError(CODE_INVALID_REQUEST, "无效的站点根目录")
        root = os.path.realpath(root_raw)
        if root != root_raw:
            raise GuardError(CODE_INVALID_REQUEST, "站点根目录必须是实际路径（无符号链接）")
        producer = bool(payload.get("producer_bound", False))
        existing_record = _read_json(self._record_path(site_id))
        if existing_record is not None:
            if existing_record["panel_name"] == domain and existing_record["root"] == root:
                row = self._owned_row(domain, root)
                if row is not None and int(row["id"]) == int(existing_record["panel_id"]):
                    return {"site_id": site_id, "action": "unchanged", "panel_id": int(row["id"]),
                            "panel_name": domain, "root": root, "domains": self._domains_for(row["id"])}
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "站点 ID 已登记到其他站点: " + site_id)
        if producer:
            if not os.path.isdir(root):
                raise GuardError(CODE_SITE_PRODUCER_CONFLICT, "producer 根目录不存在: " + root)
        elif os.path.lexists(root):
            raise GuardError(CODE_SITE_PRODUCER_CONFLICT, "非 producer 站点的根目录必须不存在: " + root)
        rows = self._site_rows(domain)
        marker = self.web.lifecycle._marker(domain, root)
        if rows:
            if len(rows) == 1 and hmac.compare_digest(str(rows[0].get("ps", "")), marker):
                return self._record_created(site_id, rows[0], domain, root, producer, "unchanged")
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "同名站点未由 Cupbearer 创建: " + domain)
        for row in self.web._domain_rows():
            if row["name"] == domain:
                raise GuardError(CODE_SITE_DOMAIN_CONFLICT, "域名已绑定其他面板项目: " + domain)
        key = safe_name(str(payload["execution_id"])) + ":" + safe_name(str(payload["step_id"]))
        directory = self._recovery_dir(payload)
        if producer:
            files = self._backup_files(directory, [self._conf_path(domain)])
            bootstrap = root
        else:
            # 面板拒绝 /www/server/ 等关键目录作为站点根目录，bootstrap 放在站点根目录旁
            bootstrap = root + ".ha-bootstrap"
            if os.path.lexists(bootstrap):
                raise GuardError(CODE_SITE_PRODUCER_CONFLICT, "bootstrap 目录已存在: " + bootstrap)
            os.makedirs(bootstrap, mode=0o755)
            files = self._backup_files(directory, [])
        self._write_manifest(directory, site_id, domain, files)
        self._intent_begin(site_id, key, "site-create", payload)
        panel_id = None
        root_created = False
        try:
            result = self.web._site_call("AddSite", {
                "webname": json.dumps({"domain": domain, "domainlist": [], "count": 0}),
                "path": bootstrap, "type": "", "version": "00", "port": "80",
                "ps": marker, "project_type": "PHP",
                "ftp": "false", "sql": "false", "codeing": "utf8",
                "ssl_auto": 0, "set_ssl": "0", "force_ssl": 0,
                "is_create_default_file": False, "redirect": "",
            })
            rows = self._site_rows(domain)
            created = rows[0] if len(rows) == 1 and hmac.compare_digest(
                str(rows[0].get("ps", "")), marker) and str(rows[0].get("path")) == bootstrap else None
            if not _succeeded(result) or created is None:
                raise GuardError(CODE_INCOMPATIBLE, "面板创建站点失败: " + _message(result))
            panel_id = int(created["id"])
            if not producer:
                # 面板 SetPath 要求根目录已存在；空目录由我们创建，失败回滚时回收
                os.makedirs(root, mode=0o755)
                root_created = True
                self._panel_ok(self.web._site_call("SetPath", {"id": panel_id, "path": root}))
                # 面板 SetSiteRunPath 读取 get.runPath（相对子目录，拼接到 sitePath 后），"/" 即站点根目录本身
                self._panel_ok(self.web._site_call("SetSiteRunPath", {"id": panel_id, "runPath": "/"}))
                created = self._owned_row(domain, root)
                if created is None:
                    raise GuardError(CODE_INCOMPATIBLE, "站点根目录未按预期更新: " + domain)
            self._strip_panel_php(domain)
            self.control.configtest()
        except Exception as exc:
            detail = apache.bounded_diagnostic(str(exc))
            try:
                if panel_id is not None:
                    self.web._site_call("DeleteSite", {"id": panel_id, "webname": domain,
                                                       "path": 0, "ftp": 0, "database": 0})
                self._restore_files(files)
                if not producer and os.path.isdir(bootstrap) and not os.listdir(bootstrap):
                    os.rmdir(bootstrap)
                if root_created and os.path.isdir(root) and not os.listdir(root):
                    os.rmdir(root)
            except Exception:  # noqa: BLE001
                self._write_blocked(site_id, "site-create", {"stage": "rollback", "error": detail})
                raise GuardError(CODE_SITE_RECOVERY_FAILED, "创建回滚失败，站点已 blocked",
                                 detail={"error": detail}) from None
            self._intent_done(site_id, key, "rolled_back")
            if isinstance(exc, GuardError):
                raise
            raise GuardError(CODE_INCOMPATIBLE, "站点创建失败，已回滚", detail=detail) from None
        if not producer:
            shutil.rmtree(bootstrap, ignore_errors=True)
        self._record_created(site_id, created, domain, root, producer, "created")
        self._intent_done(site_id, key, "done")
        return {"site_id": site_id, "action": "created", "panel_id": int(created["id"]),
                "panel_name": domain, "root": root, "domains": self._domains_for(created["id"])}

    def _panel_ok(self, result):
        if not _succeeded(result):
            raise GuardError(CODE_INCOMPATIBLE, "面板站点接口失败: " + _message(result))

    def _record_created(self, site_id, row, domain, root, producer, action):
        record = {"site_id": site_id, "panel_id": int(row["id"]), "panel_name": domain,
                  "root": root, "producer_bound": producer,
                  "producer": str(row.get("ps", ""))}
        atomic_write_json(self._record_path(site_id), record)
        return {"site_id": site_id, "action": action, "panel_id": int(row["id"]),
                "panel_name": domain, "root": root, "domains": self._domains_for(row["id"])}

    # ---- site-bind ----

    def _site_bind(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        record, row = self._current(site_id)
        panel_id = int(record["panel_id"])
        add = [domain_name(name) for name in (payload.get("add") or [])]
        remove = [domain_name(name) for name in (payload.get("remove") or [])]
        if len(set(add)) != len(add) or len(set(remove)) != len(remove):
            raise GuardError(CODE_INVALID_REQUEST, "域名列表重复")
        current = set(self._domains_for(panel_id))
        primary = record["panel_name"]
        for name in remove:
            if name == primary:
                raise GuardError(CODE_SITE_POLICY_DENIED, "不允许删除主域名: " + name)
            if name not in current:
                raise GuardError(CODE_SITE_NOT_FOUND, "域名未绑定本站点: " + name)
        rows = self.web._domain_rows()
        for name in add:
            if name in current:
                continue
            if any(r["name"] == name for r in rows):
                raise GuardError(CODE_SITE_DOMAIN_CONFLICT, "域名已被其他面板项目占用: " + name)
        expected = (current | set(add)) - set(remove)
        key = safe_name(str(payload["execution_id"])) + ":" + safe_name(str(payload["step_id"]))
        self._intent_begin(site_id, key, "site-bind", payload)
        done_add, done_remove = [], []
        try:
            for name in add:
                if name in current:
                    continue
                # 面板 AddDomain 校验 id/webname(主域名)/domain(新域名) 三个字段
                self._panel_ok(self.web._site_call("AddDomain", {
                    "id": panel_id, "webname": primary, "domain": name,
                }))
                done_add.append(name)
            for name in remove:
                self._panel_ok(self.web._site_call("DelDomain", {
                    "id": panel_id, "webname": primary, "domain": name, "port": 80,
                }))
                done_remove.append(name)
            text = self._strip_panel_php(primary)
            vhosts = apache.parse_vhosts(text)
            for scheme_ports in ((80,), (443,)):
                names = set()
                for vhost in vhosts:
                    if set(vhost["ports"]) & set(scheme_ports):
                        names.add(vhost["server_name"])
                        names.update(vhost["aliases"])
                if not expected <= names:
                    raise GuardError(CODE_SITE_VERIFY_FAILED, "vhost 未覆盖全部域名",
                                     detail={"missing": sorted(expected - names), "ports": list(scheme_ports)})
        except Exception as exc:
            detail = apache.bounded_diagnostic(str(exc))
            try:
                for name in done_add:
                    self.web._site_call("DelDomain", {"id": panel_id, "webname": primary,
                                                      "domain": name, "port": 80})
                for name in done_remove:
                    self.web._site_call("AddDomain", {"id": panel_id, "webname": primary,
                                                      "domain": name})
                self._strip_panel_php(primary)
                self.control.configtest()
                self.control.reload()
            except Exception:  # noqa: BLE001
                self._write_blocked(site_id, "site-bind", {"stage": "rollback", "error": detail})
                raise GuardError(CODE_SITE_RECOVERY_FAILED, "域名回滚失败，站点已 blocked",
                                 detail={"error": detail}) from None
            self._intent_done(site_id, key, "rolled_back")
            if isinstance(exc, GuardError):
                raise
            raise GuardError(CODE_INCOMPATIBLE, "域名绑定失败，已回滚", detail=detail) from None
        self._intent_done(site_id, key, "done")
        return {"site_id": site_id, "action": "bound", "domains": sorted(expected),
                "added": done_add, "removed": done_remove}

    # ---- site-configure ----

    def _site_configure(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        record, row = self._current(site_id)
        self._require_static(record, row)
        spec = payload.get("spec")
        if not isinstance(spec, dict):
            raise GuardError(CODE_INVALID_REQUEST, "缺少 typed 配置 spec")
        text = self._strip_panel_php(record["panel_name"])
        conflicts = apache.unmanaged_conflicts(text, site_id)
        if conflicts:
            raise GuardError(CODE_SITE_POLICY_DENIED, "存在 unmanaged rewrite/proxy/handler，拒绝覆盖",
                             detail={"conflicts": conflicts})
        block = apache.render_block(site_id, record["root"], spec)
        updated = apache.replace_owned_block(text, site_id, block)
        if updated == text:
            return {"site_id": site_id, "action": "unchanged"}
        payload = {**payload, "_op": "site-configure"}
        key = safe_name(str(payload["execution_id"])) + ":" + safe_name(str(payload["step_id"]))
        info = self._conf_change(site_id, record["panel_name"], payload, key, updated)
        return {"site_id": site_id, "action": "configured", **info}

    # ---- site-cert：PEM 仅经 stdin，绝不进 argv/env/日志/错误 ----

    def _openssl(self, data, *args):
        try:
            out = self.runner(["openssl", *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=15)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("openssl unavailable") from None
        if out.returncode != 0:
            raise ValueError("openssl rejected input")
        return out.stdout

    def _validate_cert(self, cert_pem, key_pem, domains):
        if not isinstance(cert_pem, str) or not isinstance(key_pem, str):
            raise GuardError(CODE_SITE_TLS_INVALID, "证书和私钥必须是 PEM 字符串")
        cert_b, key_b = cert_pem.encode("utf-8"), key_pem.encode("utf-8")
        if not cert_b or not key_b or len(cert_b) > 512 * 1024 or len(key_b) > 64 * 1024:
            raise GuardError(CODE_SITE_TLS_INVALID, "无效的 PEM 长度")
        try:
            cert_public = self._openssl(cert_b, "x509", "-pubkey", "-noout")
            key_public = self._openssl(key_b, "pkey", "-passin", "pass:", "-pubout")
            if cert_public != key_public:
                raise ValueError("key mismatch")
            info = self._openssl(cert_b, "x509", "-noout", "-dates", "-ext",
                                 "subjectAltName").decode("ascii")
            dates = dict(re.findall(r"^(notBefore|notAfter)=(.+)$", info, re.MULTILINE))
            import ssl as _ssl
            if not _ssl.cert_time_to_seconds(dates["notBefore"]) <= time.time() < _ssl.cert_time_to_seconds(dates["notAfter"]):
                raise ValueError("outside validity")
            names = re.findall(r"DNS:([^,\s]+)", info)
            for domain in domains:
                if not any(certificate_covers(pattern, domain) for pattern in names):
                    raise ValueError("SAN missing domain")
                self._openssl(cert_b, "x509", "-noout", "-checkhost", domain)
            leaf = self._openssl(cert_b, "x509", "-outform", "DER")
            fingerprint = hashlib.sha256(cert_public).hexdigest()
        except (ValueError, KeyError, TypeError, UnicodeError):
            # 绝不回显 PEM 或 openssl 原始输出。
            raise GuardError(CODE_SITE_TLS_INVALID, "证书校验失败：PEM/私钥配对/有效期/SAN") from None
        return {"leaf": leaf, "public_key_sha256": fingerprint, "not_before": dates["notBefore"],
                "not_after": dates["notAfter"], "san": sorted(names)}

    def _site_cert(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        record, row = self._current(site_id)
        self._require_static(record, row)
        domains = self._domains_for(record["panel_id"])
        if not domains:
            raise GuardError(CODE_SITE_VERIFY_FAILED, "站点没有绑定域名")
        meta = self._validate_cert(payload.get("cert_pem"), payload.get("key_pem"), domains)
        cert_dir = os.path.join(self.panel_root, "vhost", "cert", record["panel_name"])
        fullchain = os.path.join(cert_dir, "fullchain.pem")
        privkey = os.path.join(cert_dir, "privkey.pem")
        conf_path = self._conf_path(record["panel_name"])
        served = [self.web._served_certificate(domain) for domain in domains]
        if all(der == meta["leaf"] for der in served) and os.path.isfile(fullchain):
            return {"site_id": site_id, "action": "unchanged", "domains": domains,
                    "certificate": {k: v for k, v in meta.items() if k != "leaf"}}
        directory = self._recovery_dir(payload)
        files = self._backup_files(directory, [fullchain, privkey, conf_path])
        self._write_manifest(directory, site_id, record["panel_name"], files)
        key = safe_name(str(payload["execution_id"])) + ":" + safe_name(str(payload["step_id"]))
        self._intent_begin(site_id, key, "site-cert", payload)
        conf_written = False
        try:
            os.makedirs(cert_dir, mode=0o700, exist_ok=True)
            for path, content in ((fullchain, payload["cert_pem"]), (privkey, payload["key_pem"])):
                if os.path.islink(path):
                    raise GuardError(CODE_INCOMPATIBLE, "证书路径是符号链接")
                with open(path, "w", encoding="ascii") as fh:
                    fh.write(content if content.endswith("\n") else content + "\n")
                os.chmod(path, 0o600)
            self._panel_ok(self.web._site_call("SetSSL", {
                "type": "1", "siteName": record["panel_name"],
                "key": payload["key_pem"], "csr": payload["cert_pem"],
            }))
            mode_flag = payload.get("http_to_https")
            if mode_flag is True:
                self._panel_ok(self.web._site_call("HttpToHttps", {"siteName": record["panel_name"]}))
            elif mode_flag is False:
                self._panel_ok(self.web._site_call("CloseToHttps", {"siteName": record["panel_name"]}))
            # 面板 SetSSL 会按 666 重写证书文件，私钥必须回到 0600。
            for cert_path in (fullchain, privkey):
                if os.path.isfile(cert_path):
                    os.chmod(cert_path, 0o600)
            text = self._strip_panel_php(record["panel_name"])
            if apache.unmanaged_conflicts(text, site_id):
                raise GuardError(CODE_SITE_POLICY_DENIED, "证书配置后出现 unmanaged 指令，拒绝继续")
            block = apache.render_block(site_id, record["root"], payload.get("spec") or {})
            updated = apache.replace_owned_block(text, site_id, block)
            if updated != text:
                self._write_conf(record["panel_name"], updated)
                conf_written = True
            self.control.configtest()
            self.control.reload()
            remaining = [d for d in domains if self.web._served_certificate(d) != meta["leaf"]]
            if remaining:
                raise GuardError(CODE_SITE_VERIFY_FAILED, "HTTPS 未使用导入的证书",
                                 detail={"domains": remaining})
        except Exception as exc:
            detail = apache.bounded_diagnostic(str(exc))
            try:
                self._restore_files(files)
                self.control.configtest()
                self.control.reload()
            except Exception as exc2:  # noqa: BLE001
                self._write_blocked(site_id, "site-cert",
                                    {"stage": "rollback", "error": apache.bounded_diagnostic(str(exc2))})
                raise GuardError(CODE_SITE_RECOVERY_FAILED, "证书回滚失败，站点已 blocked",
                                 detail={"error": detail}) from None
            self._intent_done(site_id, key, "rolled_back")
            if isinstance(exc, GuardError):
                raise
            raise GuardError(CODE_INCOMPATIBLE, "证书安装失败，已还原", detail=detail) from None
        self._intent_done(site_id, key, "done")
        return {"site_id": site_id, "action": "installed", "domains": domains,
                "backup_dir": directory, "conf_updated": conf_written,
                "certificate": {k: v for k, v in meta.items() if k != "leaf"}}

    # ---- site-verify：只读探活，返回 data.ok，不 raise ----

    def _probe_request(self, domain, port, tls, path):
        import http.client
        import ssl as _ssl
        try:
            if tls:
                context = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = _ssl.CERT_NONE
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
            else:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", path, headers={"Host": domain})
                response = conn.getresponse()
                body = response.read(2 * 1024 * 1024 + 1)
                return {"status": response.status,
                        "location": response.getheader("Location") or "",
                        "content_type": (response.getheader("Content-Type") or "").split(";")[0].strip().lower(),
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "body_len": len(body)}
            finally:
                conn.close()
        except (OSError, http.client.HTTPException) as exc:
            return {"error": apache.bounded_diagnostic(str(exc), 200)}

    def _site_verify(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        record, row = self._current(site_id)
        checks = payload.get("checks")
        if not isinstance(checks, list) or not checks:
            raise GuardError(CODE_INVALID_REQUEST, "缺少 checks 列表")
        probe = self.probe or self._probe_request
        default_digest = _default_doc_digest()
        results = []
        for check in checks:
            domain = domain_name(check.get("domain", record["panel_name"]))
            port = int(check.get("port", 443 if check.get("tls") else 80))
            path = check.get("path", "/")
            if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
                raise GuardError(CODE_INVALID_REQUEST, "check path 必须是本地路径")
            got = probe(domain, port, bool(check.get("tls")), path)
            failures = []
            if got.get("error"):
                failures.append("probe_error")
            else:
                if "expect_status" in check and got["status"] != int(check["expect_status"]):
                    failures.append("status")
                if "expect_sha256" in check and got["body_sha256"] != check["expect_sha256"]:
                    failures.append("body_sha256")
                if "expect_content_type" in check and got["content_type"] != str(check["expect_content_type"]).lower():
                    failures.append("content_type")
                if "expect_location" in check:
                    want = str(check["expect_location"])
                    loc = got["location"]
                    # Apache Redirect* 会把相对目标渲染为绝对 URL，按路径部分比较。
                    if loc.startswith(("http://", "https://")):
                        loc = urlsplit(loc).path or "/"
                    if loc != want:
                        failures.append("location")
                if default_digest and got["body_sha256"] == default_digest:
                    failures.append("panel_default_page")
            results.append({"domain": domain, "port": port, "path": path,
                            "ok": not failures, "failures": failures, "got": got})
        ok = all(item["ok"] for item in results)
        return {"ok": ok, "code": "ok" if ok else CODE_SITE_VERIFY_FAILED,
                "site_id": site_id, "results": results}

    # ---- site-restore ----

    def _site_restore(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        directory = payload.get("backup_dir")
        if not isinstance(directory, str) or not os.path.isabs(directory):
            raise GuardError(CODE_INVALID_REQUEST, "backup_dir 必须是绝对路径")
        recovery_root = os.path.realpath(os.path.join(self.config.run_dir, "recovery"))
        if os.path.realpath(directory) != directory or not directory.startswith(recovery_root + os.sep):
            raise GuardError(CODE_SITE_POLICY_DENIED, "backup_dir 必须位于 recovery 目录内")
        try:
            manifest = _read_json(os.path.join(directory, "manifest.json"))
            if manifest is None or manifest.get("site_id") != site_id or not isinstance(manifest.get("files"), list):
                raise GuardError(CODE_SITE_RECOVERY_FAILED, "备份 manifest 无效")
            files = manifest["files"]
            for entry in files:
                if not entry.get("saved"):
                    # 备份时不存在的文件：恢复语义就是删除操作后新建的文件，
                    # 现存与否不作为拒绝条件（删除由 _restore_files 执行）。
                    continue
                if os.path.realpath(entry["saved"]) != entry["saved"] or not entry["saved"].startswith(directory + os.sep):
                    raise GuardError(CODE_SITE_RECOVERY_FAILED, "备份文件路径越界")
                try:
                    with open(entry["saved"], "rb") as fh:
                        digest = hashlib.sha256(fh.read()).hexdigest()
                except OSError:
                    raise GuardError(CODE_SITE_RECOVERY_FAILED, "备份文件缺失") from None
                if digest != entry.get("sha256"):
                    raise GuardError(CODE_SITE_RECOVERY_FAILED, "备份 digest 校验失败")
        except GuardError as exc:
            self._write_blocked(site_id, "site-restore",
                                {"stage": "validate", "error": apache.bounded_diagnostic(exc.message)})
            raise
        try:
            self._restore_files(files)
            self.control.configtest()
            self.control.reload()
        except Exception as exc:  # noqa: BLE001
            detail = apache.bounded_diagnostic(str(exc))
            self._write_blocked(site_id, "site-restore", {"stage": "restore", "error": detail})
            raise GuardError(CODE_SITE_RECOVERY_FAILED, "恢复失败，站点保持 blocked",
                             detail={"error": detail}) from None
        pending = self._journal_pending(site_id)
        if pending:
            self._intent_done(site_id, pending["key"], "restored")
        verify_data = None
        if payload.get("checks"):
            verify_data = self._site_verify({**payload, "site_id": site_id})
            if not verify_data["ok"]:
                self._write_blocked(site_id, "site-restore", {"stage": "verify", "results": verify_data["results"]})
                raise GuardError(CODE_SITE_VERIFY_FAILED, "恢复后校验失败，站点保持 blocked",
                                 detail=verify_data)
        self._clear_blocked(site_id)
        return {"site_id": site_id, "action": "restored", "restored_files": len(files),
                "verify": verify_data}

    # ---- site-remove ----

    def _panel_log_paths(self, panel_name):
        paths = set()
        for base in ("/www/wwwlogs", os.path.join(self.panel_root, "logs", "sites")):
            if not os.path.isdir(base):
                continue
            for name in os.listdir(base):
                if name == panel_name or name.startswith(panel_name + ".") or name.startswith(panel_name + "_"):
                    paths.add(os.path.join(base, name))
        return paths

    def _shared_cert_paths(self, record):
        cert_dir = os.path.join(self.panel_root, "vhost", "cert", record["panel_name"])
        if not os.path.isdir(cert_dir):
            return []
        apache_dir = os.path.join(self.panel_root, "vhost", "apache")
        referenced = False
        if os.path.isdir(apache_dir):
            for name in os.listdir(apache_dir):
                if name == record["panel_name"] + ".conf" or not name.endswith(".conf"):
                    continue
                try:
                    with open(os.path.join(apache_dir, name), "r", encoding="utf-8", errors="replace") as fh:
                        if cert_dir in fh.read():
                            referenced = True
                            break
                except OSError:
                    continue
        if referenced:
            return []
        return [os.path.join(cert_dir, name) for name in sorted(os.listdir(cert_dir))]

    def _root_inventory(self, root):
        entries = {}
        for base, dirs, names in os.walk(root):
            for name in dirs + names:
                path = os.path.join(base, name)
                try:
                    stat = os.lstat(path)
                except OSError:
                    continue
                entries[path] = (stat.st_mode, stat.st_size, stat.st_mtime_ns)
        return entries

    def _site_remove(self, payload):
        site_id = apache.valid_site_id(payload.get("site_id"))
        retirement = payload.get("retirement")
        if (not isinstance(retirement, dict) or not retirement.get("execution_id")
                or not retirement.get("plan_digest")):
            raise GuardError(CODE_SITE_APPROVAL_REQUIRED, "site-remove 需要 retirement 审批信息")
        retired = _read_json(self._retired_path(site_id))
        record = _read_json(self._record_path(site_id))
        if retired is not None:
            rows = self._site_rows(retired["name"])
            if not rows and not os.path.lexists(retired["root"]):
                return {"site_id": site_id, "action": "already_retired", "replayed": True}
            if record is None:
                raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "站点 ID 已退役且被复用，拒绝删除")
        if record is None:
            raise GuardError(CODE_SITE_NOT_FOUND, "站点未由 Cupbearer 登记: " + site_id)
        rows = self._site_rows(record["panel_name"])
        row = next((r for r in rows if int(r["id"]) == int(record["panel_id"])), None)
        if row is None or len(rows) > 1 or str(row.get("path")) != record["root"]:
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "面板登记已变化，拒绝删除: " + record["panel_name"])
        if not hmac.compare_digest(str(row.get("ps", "")), self.web.lifecycle._marker(record["panel_name"], record["root"])):
            raise GuardError(CODE_SITE_OWNERSHIP_CONFLICT, "站点 marker 不匹配，拒绝删除")
        self._require_static(record, row)
        root = record["root"]
        producer = bool(record["producer_bound"])
        key = safe_name(str(payload["execution_id"])) + ":" + safe_name(str(payload["step_id"]))
        text = self._read_conf(record["panel_name"])
        inventory = {
            "logs": sorted(self._panel_log_paths(record["panel_name"])),
            "shared_cert_files": self._shared_cert_paths(record),
            "includes": sorted({value for vhost in apache.parse_vhosts(text) for value in vhost["includes"]}),
            "owned_block": apache.has_owned_block(text, site_id),
        }
        sentinel = None
        before = None
        if producer:
            if not os.path.isdir(root):
                raise GuardError(CODE_SITE_PRODUCER_CONFLICT, "producer 根目录缺失: " + root)
            before = self._root_inventory(root)
        else:
            sentinel = os.path.join(root, ".ha-retire-" + safe_name(site_id))
        self._intent_begin(site_id, key, "site-remove", payload)
        try:
            if sentinel is not None:
                os.makedirs(root, mode=0o755, exist_ok=True)
                with open(sentinel, "w", encoding="ascii") as fh:
                    fh.write("retired " + site_id + "\n")
            self._panel_ok(self.web._site_call("DeleteSite", {
                "id": int(record["panel_id"]), "webname": record["panel_name"],
                "path": 0, "ftp": 0, "database": 0,
            }))
            if self._site_rows(record["panel_name"]):
                raise GuardError(CODE_SITE_REMOVAL_UNSAFE, "面板站点登记仍存在")
            if sentinel is not None:
                if not os.path.isfile(sentinel):
                    raise GuardError(CODE_SITE_REMOVAL_UNSAFE, "站点内容未保留（sentinel 丢失）")
            elif self._root_inventory(root) != before:
                raise GuardError(CODE_SITE_REMOVAL_UNSAFE, "producer 内容发生变化，删除不安全")
        except Exception as exc:
            detail = apache.bounded_diagnostic(str(exc))
            self._write_blocked(site_id, "site-remove", {"stage": "remove", "error": detail})
            if isinstance(exc, GuardError):
                raise
            raise GuardError(CODE_SITE_REMOVAL_UNSAFE, "站点删除未完成，站点已 blocked", detail=detail) from None
        removed = []
        for path in inventory["logs"] + inventory["shared_cert_files"]:
            try:
                if os.path.isfile(path) and not os.path.islink(path):
                    os.unlink(path)
                    removed.append(path)
            except OSError:
                pass
        if sentinel is not None:
            try:
                os.unlink(sentinel)
                if os.path.isdir(root) and not os.listdir(root):
                    os.rmdir(root)
            except OSError:
                pass
        atomic_write_json(self._retired_path(site_id), {
            "panel_id": int(record["panel_id"]), "name": record["panel_name"], "root": root,
            "execution_id": retirement["execution_id"], "plan_digest": retirement["plan_digest"],
        })
        try:
            os.unlink(self._record_path(site_id))
        except OSError:
            pass
        self._clear_blocked(site_id)
        self._intent_done(site_id, key, "done")
        return {"site_id": site_id, "action": "removed", "panel_id": int(record["panel_id"]),
                "inventory": inventory, "cleanup_removed": removed, "content_preserved": producer}


