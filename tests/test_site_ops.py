import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from ha_service_guard import cli
from ha_service_guard.core import site_caps, site_ops
from ha_service_guard.core.errors import (
    CODE_INCOMPATIBLE,
    CODE_INVALID_REQUEST,
    CODE_SITE_APPROVAL_REQUIRED,
    CODE_SITE_BUSY,
    CODE_SITE_CAPABILITY_UNSUPPORTED,
    CODE_SITE_DOMAIN_CONFLICT,
    CODE_SITE_OWNERSHIP_CONFLICT,
    CODE_SITE_POLICY_DENIED,
    CODE_SITE_PRODUCER_CONFLICT,
    CODE_SITE_RECOVERY_FAILED,
    CODE_SITE_REMOVAL_UNSAFE,
    CODE_SITE_TLS_INVALID,
    CODE_SITE_VERIFY_FAILED,
    GuardError,
)
from ha_service_guard.core.panel_projects import PanelProjectProvider
from ha_service_guard.core.site_ops import SiteOps, sign_request
from ha_service_guard.core.web import PanelWeb

from tests.helpers import make_config

APACHE_24 = b"Server version: Apache/2.4.52 (Unix)\nServer built:   Jan 1 2026\n"


class StubRunner:
    """apachectl 全部 stub；openssl 走真实子进程但记录 argv（断言 PEM 不进 argv）。"""

    def __init__(self, apachectl):
        self.apachectl = apachectl
        self.calls = []
        self.configtest_failures = 0  # >0: 接下来失败 N 次；-1: 一直失败

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), sorted(kwargs)))
        if argv[0] == "openssl":
            return subprocess.run(argv, **kwargs)
        flag = argv[1] if len(argv) > 1 else ""
        if flag == "-v":
            return subprocess.CompletedProcess(argv, 0, stdout=APACHE_24, stderr=b"")
        if flag == "-t":
            if self.configtest_failures != 0:
                if self.configtest_failures > 0:
                    self.configtest_failures -= 1
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"Syntax error")
            return subprocess.CompletedProcess(argv, 0, stdout=b"Syntax OK", stderr=b"")
        if flag == "-M":
            return subprocess.CompletedProcess(argv, 0, stdout=b"rewrite_module (shared)\n", stderr=b"")
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")


class StubPanel:
    """内存版面板：sites/domain 行 + vhost conf 文件；记录所有 _site_call。"""

    def __init__(self, panel_root):
        self.panel_root = Path(panel_root)
        self.sites = []
        self.domains = []
        self.calls = []
        self.next_id = 1
        self.fail = {}
        self.cover_443_aliases = True
        self.delete_touches_root = False
        self.bt_domain_shapes = False

    def conf_path(self, name):
        return self.panel_root / "vhost" / "apache" / (name + ".conf")

    def _row(self, panel_id):
        return next(r for r in self.sites if int(r["id"]) == int(panel_id))

    def regen_conf(self, name):
        row = next(r for r in self.sites if r["name"] == name)
        names = sorted(d["name"] for d in self.domains if int(d["pid"]) == int(row["id"]))
        aliases = [n for n in names if n != row["name"]]
        blocks = []
        for port in (80, 443):
            alias_line = ""
            if aliases and (port == 80 or self.cover_443_aliases):
                alias_line = "    ServerAlias " + " ".join(aliases) + "\n"
            ssl_line = "    SSLEngine on\n" if port == 443 else ""
            # 真实面板每次生成 conf 都注入默认 php-cgi-00 处理块
            php = ('    #PHP\n    <FilesMatch \\.php$>\n'
                   '            SetHandler "proxy:unix:/tmp/php-cgi-00.sock|fcgi://localhost"\n'
                   '    </FilesMatch>\n')
            blocks.append(
                "<VirtualHost *:{}>\n    ServerName {}\n{}    DocumentRoot \"{}\"\n{}{}</VirtualHost>\n".format(
                    port, row["name"], alias_line, row["path"], ssl_line, php))
        path = self.conf_path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(blocks))

    def site_call(self, action, fields):
        self.calls.append((action, dict(fields)))
        if action in self.fail:
            return self.fail[action]
        if action == "AddSite":
            domain = json.loads(fields["webname"])["domain"]
            pid = self.next_id
            self.next_id += 1
            self.sites.append({"id": pid, "name": domain, "path": fields["path"],
                               "ps": fields["ps"], "project_type": "PHP"})
            self.domains.append({"pid": pid, "name": domain, "port": 80})
            self.regen_conf(domain)
            # 真实面板 AddSite 只返回 siteStatus/siteId，没有 status/msg 键
            return {"siteStatus": True, "siteId": pid}
        elif action == "SetPath":
            # 真实面板 SetPath 要求目标目录已存在
            if not os.path.exists(fields["path"]):
                return {"status": False, "msg": "path not exists"}
            row = self._row(fields["id"])
            row["path"] = fields["path"]
            self.regen_conf(row["name"])
        elif action == "DeleteSite":
            row = self._row(fields["id"])
            if self.delete_touches_root:
                root = Path(row["path"])
                root.mkdir(parents=True, exist_ok=True)
                (root / "panel-leftover").write_text("panel touched root")
            self.sites.remove(row)
            self.domains = [d for d in self.domains if int(d["pid"]) != int(row["id"])]
            try:
                self.conf_path(row["name"]).unlink()
            except OSError:
                pass
        elif action == "AddDomain":
            # 真实面板校验 id/webname(主域名)/domain(新域名)
            row = self._row(fields["id"])
            if fields.get("webname") != row["name"] or not fields.get("domain"):
                return {"status": False, "msg": "invalid webname/domain"}
            self.domains.append({"pid": fields["id"], "name": fields["domain"], "port": 80})
            self.regen_conf(row["name"])
            if self.bt_domain_shapes:
                return {"domains": [{"name": fields["domain"], "status": True, "msg": "添加成功"}],
                        "not_ssl": [], "tip": ""}
        elif action == "DelDomain":
            row = self._row(fields["id"])
            if fields.get("webname") != row["name"] or not fields.get("domain"):
                return {"status": False, "msg": "invalid webname/domain"}
            self.domains = [d for d in self.domains
                            if not (int(d["pid"]) == int(fields["id"]) and d["name"] == fields["domain"])]
            self.regen_conf(row["name"])
            if self.bt_domain_shapes:
                return {"domains": [{"name": fields["domain"], "status": True, "msg": "删除成功"}]}
        elif action == "SetSSL":
            # 宝塔 SetSSL 会按 666 重写证书文件，插件必须事后收回权限
            cert_dir = self.panel_root / "vhost" / "cert" / fields["siteName"]
            for fname in ("fullchain.pem", "privkey.pem"):
                p = cert_dir / fname
                if p.exists():
                    os.chmod(str(p), 0o666)
            self.regen_conf(fields["siteName"])
        elif action == "HttpToHttps":
            path = self.conf_path(fields["siteName"])
            text = path.read_text()
            if "#HTTP_TO_HTTPS_START" not in text:
                block = ("#HTTP_TO_HTTPS_START\n<IfModule mod_rewrite.c>\n"
                         "    RewriteEngine on\n    RewriteCond %{SERVER_PORT} !^443$\n"
                         "    RewriteRule (.*) https://%{SERVER_NAME}$1 [L,R=301]\n"
                         "</IfModule>\n#HTTP_TO_HTTPS_END\n")
                path.write_text(text.replace("<VirtualHost *:80>\n", "<VirtualHost *:80>\n" + block, 1))
            # aaPanel v2 public.return_message：status 整数 0 + message.result
            return {"status": 0, "message": {"result": "ok"}}
        elif action == "CloseToHttps":
            path = self.conf_path(fields["siteName"])
            path.write_text(re.sub(r"#HTTP_TO_HTTPS_START.*?#HTTP_TO_HTTPS_END\n?", "",
                                   path.read_text(), flags=re.DOTALL))
            return {"status": 0, "message": {"result": "ok"}}
        return {"status": True, "msg": "ok"}

    def actions(self, name):
        return [fields for action, fields in self.calls if action == name]


def generate_cert(directory, san="DNS:*.example.com"):
    key_path = Path(directory) / "key.pem"
    cert_path = Path(directory) / "cert.pem"
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1", "-subj", "/CN=demo.example.com",
        "-addext", "subjectAltName=" + san, "-keyout", str(key_path), "-out", str(cert_path),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    return cert_path.read_text(), key_path.read_text()


class SiteOpsBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.panel_root = self.root / "panel"
        (self.panel_root / "data").mkdir(parents=True)
        (self.panel_root / "data" / "webserver.pl").write_text("apache")
        self.proof_path = self.root / "proof.json"
        self.write_proof()
        self.cfg = make_config(str(self.root))
        self.panel = StubPanel(self.panel_root)
        self.runner = StubRunner(str(self.root / "apachectl"))
        self.provider = PanelProjectProvider()
        self.ops = self.make_ops()
        for target, name, replacement in (
            (self.provider, "_rows", lambda: self.panel.sites),
            (self.ops.web, "_domain_rows", lambda: self.panel.domains),
            (self.ops.web, "_site_call", self.panel.site_call),
        ):
            p = patch.object(target, name, side_effect=replacement)
            p.start()
            self.addCleanup(p.stop)

    def make_ops(self, **kwargs):
        params = dict(
            panel_root=str(self.panel_root), apachectl=str(self.root / "apachectl"),
            runner=self.runner, proof_path=str(self.proof_path),
            panel_build="9.0.0", plugin_revision="1.2.0",
        )
        params.update(kwargs)
        return SiteOps(self.cfg, self.provider, **params)

    def write_proof(self, **overrides):
        proof = {"panel_build": "9.0.0", "apache_version": "2.4.52", "plugin_revision": "1.2.0",
                 "proven_actions": list(site_caps.SITE_ACTIONS)}
        proof.update(overrides)
        self.proof_path.write_text(json.dumps(proof))

    def signed(self, op, body, ts=None, nonce=None):
        ts = str(int(time.time()) if ts is None else ts)
        nonce = nonce or "n-" + uuid.uuid4().hex
        payload = {**body, "ts": ts, "nonce": nonce}
        payload["signature"] = sign_request(self.cfg.secret, op, ts, nonce, payload)
        return payload

    def run_op(self, op, body):
        return self.ops.run(op, self.signed(op, body))

    def assert_code(self, code, op, body):
        with self.assertRaises(GuardError) as ctx:
            self.run_op(op, body)
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception

    def create_site(self, site_id="demo", domain="demo.example.com", producer=False,
                    exec_id="exec-create", step="s1"):
        root = self.root / "sites" / site_id
        if producer:
            root.mkdir(parents=True)
            (root / "index.html").write_text("producer output")
        body = {"site_id": site_id, "domain": domain, "root": str(root),
                "execution_id": exec_id, "step_id": step}
        if producer:
            body["producer_bound"] = True
        return self.run_op("site-create", body), root


class AuthAndGatingTests(SiteOpsBase):
    def test_bad_signature_rejected(self):
        payload = self.signed("site-inspect", {"site_id": "demo"})
        payload["signature"] = "0" * 64
        with self.assertRaises(GuardError) as ctx:
            self.ops.run("site-inspect", payload)
        self.assertEqual(ctx.exception.code, CODE_INVALID_REQUEST)

    def test_stale_timestamp_rejected(self):
        body = self.signed("site-inspect", {"site_id": "demo"}, ts=int(time.time()) - 3600)
        with self.assertRaises(GuardError) as ctx:
            self.ops.run("site-inspect", body)
        self.assertEqual(ctx.exception.code, CODE_INVALID_REQUEST)

    def test_nonce_replay_rejected(self):
        payload = self.signed("site-inspect", {"site_id": "demo"})
        self.ops.run("site-inspect", payload)
        with self.assertRaises(GuardError) as ctx:
            self.ops.run("site-inspect", payload)
        self.assertEqual(ctx.exception.code, CODE_INVALID_REQUEST)

    def test_missing_auth_fields_rejected(self):
        with self.assertRaises(GuardError) as ctx:
            self.ops.run("site-inspect", {"site_id": "demo"})
        self.assertEqual(ctx.exception.code, CODE_INVALID_REQUEST)

    def test_missing_proof_disables_operations(self):
        self.proof_path.unlink()
        exc = self.assert_code(CODE_SITE_CAPABILITY_UNSUPPORTED, "site-inspect", {"site_id": "demo"})
        self.assertEqual(exc.detail["reason"], "proof_missing")

    def test_unproven_action_disabled_individually(self):
        self.write_proof(proven_actions=[a for a in site_caps.SITE_ACTIONS if a != "site-remove"])
        exc = self.assert_code(CODE_SITE_CAPABILITY_UNSUPPORTED, "site-remove", {"site_id": "demo"})
        self.assertEqual(exc.detail["reason"], "action_unproven")
        self.run_op("site-inspect", {"site_id": "demo"})


class CreateTests(SiteOpsBase):
    def test_non_producer_uses_bootstrap_and_never_writes_root(self):
        result, root = self.create_site()
        self.assertEqual(result["action"], "created")
        add = self.panel.actions("AddSite")
        self.assertEqual(len(add), 1)
        bootstrap = str(root) + ".ha-bootstrap"
        self.assertEqual(add[0]["path"], bootstrap)
        self.assertEqual(add[0]["version"], "00")
        self.assertEqual(add[0]["ftp"], "false")
        self.assertEqual(add[0]["sql"], "false")
        self.assertEqual(self.panel.actions("SetPath")[0]["path"], str(root))
        self.assertEqual(self.panel.actions("SetSiteRunPath")[0]["runPath"], "/")
        self.assertFalse(os.path.exists(bootstrap))
        # SetPath 需要根目录存在：插件创建空目录，但不写入任何文件
        self.assertTrue(root.is_dir())
        self.assertEqual(os.listdir(root), [])
        self.assertEqual(self.panel.sites[0]["path"], str(root))
        record = json.loads((Path(self.cfg.run_dir) / "sites" / "demo.json").read_text())
        self.assertFalse(record["producer_bound"])

    def test_non_producer_existing_root_is_producer_conflict(self):
        root = self.root / "sites" / "demo"
        root.mkdir(parents=True)
        self.assert_code(CODE_SITE_PRODUCER_CONFLICT, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com", "root": str(root),
                          "execution_id": "e1", "step_id": "s1"})
        self.assertEqual(self.panel.actions("AddSite"), [])

    def test_producer_missing_root_is_producer_conflict(self):
        root = self.root / "sites" / "demo"
        self.assert_code(CODE_SITE_PRODUCER_CONFLICT, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com", "root": str(root),
                          "producer_bound": True, "execution_id": "e1", "step_id": "s1"})

    def test_producer_create_keeps_content_and_skips_setpath(self):
        result, root = self.create_site(producer=True)
        self.assertEqual(result["action"], "created")
        self.assertEqual(self.panel.actions("AddSite")[0]["path"], str(root))
        self.assertEqual(self.panel.actions("SetPath"), [])
        self.assertEqual(sorted(os.listdir(root)), ["index.html"])
        self.assertEqual((root / "index.html").read_text(), "producer output")

    def test_same_name_without_marker_is_ownership_conflict(self):
        self.panel.sites.append({"id": 7, "name": "demo.example.com", "path": "/somewhere",
                                 "ps": "someone else", "project_type": "PHP"})
        self.assert_code(CODE_SITE_OWNERSHIP_CONFLICT, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com",
                          "root": str(self.root / "sites" / "demo"),
                          "execution_id": "e1", "step_id": "s1"})

    def test_replay_returns_cached_result_without_second_addsite(self):
        body = {"site_id": "demo", "domain": "demo.example.com",
                "root": str(self.root / "sites" / "demo"),
                "execution_id": "exec-1", "step_id": "s1"}
        first = self.run_op("site-create", body)
        second = self.run_op("site-create", body)
        self.assertTrue(second["replayed"])
        self.assertEqual(second["panel_id"], first["panel_id"])
        self.assertEqual(len(self.panel.actions("AddSite")), 1)

    def test_replay_with_different_params_rejected(self):
        body = {"site_id": "demo", "domain": "demo.example.com",
                "root": str(self.root / "sites" / "demo"),
                "execution_id": "exec-1", "step_id": "s1"}
        self.run_op("site-create", body)
        self.assert_code(CODE_INVALID_REQUEST, "site-create",
                         {**body, "root": str(self.root / "sites" / "other")})

    def test_mutation_requires_execution_id(self):
        self.assert_code(CODE_SITE_APPROVAL_REQUIRED, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com",
                          "root": str(self.root / "sites" / "demo"), "step_id": "s1"})

    def test_same_id_same_target_is_unchanged(self):
        self.create_site()
        result, _ = self.create_site(exec_id="exec-2")
        self.assertEqual(result["action"], "unchanged")
        self.assertEqual(len(self.panel.actions("AddSite")), 1)

    def test_create_strips_panel_php_block(self):
        self.create_site()
        conf = self.panel.conf_path("demo.example.com").read_text()
        self.assertNotIn("php-cgi-00", conf)
        self.assertNotIn("#PHP", conf)

    def test_producer_create_strips_panel_php_block(self):
        self.create_site(producer=True)
        self.assertNotIn("php-cgi-00", self.panel.conf_path("demo.example.com").read_text())

    def test_setpath_runpath_failure_rolls_back_created_root(self):
        self.panel.fail["SetSiteRunPath"] = {"status": False, "msg": "run path failed"}
        root = self.root / "sites" / "demo"
        self.assert_code(CODE_INCOMPATIBLE, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com", "root": str(root),
                          "execution_id": "e1", "step_id": "s1"})
        self.assertFalse(os.path.lexists(root))
        self.assertFalse(os.path.lexists(str(root) + ".ha-bootstrap"))
        self.assertEqual(self.panel.sites, [])
        self.assertIsNone(self.ops._journal_pending("demo"))


class BindTests(SiteOpsBase):
    def setUp(self):
        super().setUp()
        self.create_site()

    def test_remove_primary_domain_denied(self):
        self.assert_code(CODE_SITE_POLICY_DENIED, "site-bind",
                         {"site_id": "demo", "remove": ["demo.example.com"],
                          "execution_id": "e1", "step_id": "s1"})

    def test_add_occupied_domain_conflict(self):
        self.panel.domains.append({"pid": 99, "name": "taken.example.com", "port": 80})
        self.assert_code(CODE_SITE_DOMAIN_CONFLICT, "site-bind",
                         {"site_id": "demo", "add": ["taken.example.com"],
                          "execution_id": "e1", "step_id": "s1"})

    def test_add_and_remove_alias_updates_both_vhosts(self):
        result = self.run_op("site-bind", {"site_id": "demo", "add": ["alias.example.com"],
                                           "execution_id": "e1", "step_id": "s1"})
        self.assertEqual(result["domains"], ["alias.example.com", "demo.example.com"])
        conf = self.panel.conf_path("demo.example.com").read_text()
        self.assertEqual(conf.count("ServerAlias alias.example.com"), 2)
        result = self.run_op("site-bind", {"site_id": "demo", "remove": ["alias.example.com"],
                                           "execution_id": "e2", "step_id": "s1"})
        self.assertEqual(result["domains"], ["demo.example.com"])

    def test_bind_accepts_bt_domains_shape_success(self):
        # 宝塔 AddDomain 成功返回 {"domains":[{status:true}]}，无顶层 status，不得误判为失败
        self.panel.bt_domain_shapes = True
        result = self.run_op("site-bind", {"site_id": "demo", "add": ["alias.example.com"],
                                           "execution_id": "e1", "step_id": "s1"})
        self.assertEqual(result["action"], "bound")
        self.assertEqual([d["name"] for d in self.panel.domains],
                         ["demo.example.com", "alias.example.com"])

    def test_verify_failure_rolls_back_domains(self):
        self.panel.cover_443_aliases = False
        self.assert_code(CODE_SITE_VERIFY_FAILED, "site-bind",
                         {"site_id": "demo", "add": ["alias.example.com"],
                          "execution_id": "e1", "step_id": "s1"})
        self.assertEqual([d["name"] for d in self.panel.domains], ["demo.example.com"])
        self.assertIsNone(self.ops._journal_pending("demo"))
        self.assertNotIn("php-cgi-00", self.panel.conf_path("demo.example.com").read_text())

    def test_bind_sends_panel_fields_and_strips_regenerated_php(self):
        self.run_op("site-bind", {"site_id": "demo", "add": ["alias.example.com"],
                                  "execution_id": "e1", "step_id": "s1"})
        add = self.panel.actions("AddDomain")[0]
        self.assertEqual(add["webname"], "demo.example.com")
        self.assertEqual(add["domain"], "alias.example.com")
        self.assertNotIn("php-cgi-00", self.panel.conf_path("demo.example.com").read_text())
        self.run_op("site-bind", {"site_id": "demo", "remove": ["alias.example.com"],
                                  "execution_id": "e2", "step_id": "s1"})
        remove = self.panel.actions("DelDomain")[0]
        self.assertEqual(remove["webname"], "demo.example.com")
        self.assertEqual(remove["domain"], "alias.example.com")
        self.assertEqual(remove["port"], 80)


class ConfigureTests(SiteOpsBase):
    def setUp(self):
        super().setUp()
        _, self.site_root = self.create_site()
        self.conf = self.panel.conf_path("demo.example.com")
        self.original = self.conf.read_text()
        self.spec = {"routing": "spa", "spa_routes": ["/app"]}

    def configure(self, exec_id="e1", spec=None):
        return self.run_op("site-configure",
                           {"site_id": "demo", "spec": self.spec if spec is None else spec,
                            "execution_id": exec_id, "step_id": "s1"})

    def test_unmanaged_rewrite_outside_block_denied(self):
        self.conf.write_text(self.original.replace(
            "</VirtualHost>", "    RewriteRule ^/x /y [L]\n</VirtualHost>", 1))
        exc = self.assert_code(CODE_SITE_POLICY_DENIED, "site-configure",
                               {"site_id": "demo", "spec": self.spec,
                                "execution_id": "e1", "step_id": "s1"})
        self.assertTrue(exc.detail["conflicts"])

    def test_configure_writes_owned_block_and_backup(self):
        result = self.configure()
        self.assertEqual(result["action"], "configured")
        text = self.conf.read_text()
        self.assertEqual(text.count("# BEGIN HA-MANAGED demo"), 2)
        self.assertIn("RewriteRule ^/(?:app)/?$ /index.html [L]", text)
        manifest = json.loads((Path(result["backup_dir"]) / "manifest.json").read_text())
        self.assertEqual(manifest["site_id"], "demo")
        saved = Path(manifest["files"][0]["saved"])
        self.assertEqual(saved.read_text(), self.original)

    def test_same_spec_second_time_unchanged(self):
        self.configure()
        self.assertEqual(self.configure(exec_id="e2")["action"], "unchanged")

    def test_configtest_failure_restores_original_conf(self):
        self.runner.configtest_failures = 1
        with self.assertRaises(GuardError) as ctx:
            self.configure()
        self.assertEqual(ctx.exception.code, CODE_INCOMPATIBLE)
        self.assertEqual(self.conf.read_text(), self.original)
        self.assertIsNone(self.ops._journal_pending("demo"))

    def test_custom_php_handler_still_conflicts(self):
        self.conf.write_text(self.original.replace(
            "</VirtualHost>",
            '    #PHP\n    <FilesMatch \\.php$>\n'
            '            SetHandler "proxy:unix:/tmp/php-cgi-74.sock|fcgi://localhost"\n'
            '    </FilesMatch>\n</VirtualHost>', 1))
        exc = self.assert_code(CODE_SITE_POLICY_DENIED, "site-configure",
                               {"site_id": "demo", "spec": self.spec,
                                "execution_id": "e1", "step_id": "s1"})
        self.assertTrue(exc.detail["conflicts"])

    def test_exact_https_redirect_block_is_exempt(self):
        block = ("#HTTP_TO_HTTPS_START\n<IfModule mod_rewrite.c>\n"
                 "    RewriteEngine on\n    RewriteCond %{SERVER_PORT} !^443$\n"
                 "    RewriteRule (.*) https://%{SERVER_NAME}$1 [L,R=301]\n"
                 "</IfModule>\n#HTTP_TO_HTTPS_END\n")
        self.conf.write_text(self.original.replace("</VirtualHost>", block + "</VirtualHost>", 1))
        self.assertEqual(self.configure()["action"], "configured")

    def test_tampered_https_redirect_block_denied(self):
        block = ("#HTTP_TO_HTTPS_START\n<IfModule mod_rewrite.c>\n"
                 "    RewriteEngine on\n    RewriteCond %{SERVER_PORT} !^443$\n"
                 "    RewriteRule (.*) https://evil.example.com$1 [L,R=301]\n"
                 "</IfModule>\n#HTTP_TO_HTTPS_END\n")
        self.conf.write_text(self.original.replace("</VirtualHost>", block + "</VirtualHost>", 1))
        self.assert_code(CODE_SITE_POLICY_DENIED, "site-configure",
                         {"site_id": "demo", "spec": self.spec,
                          "execution_id": "e1", "step_id": "s1"})

    def test_failed_rollback_blocks_site_until_restore(self):
        self.runner.configtest_failures = -1
        self.assert_code(CODE_SITE_RECOVERY_FAILED, "site-configure",
                         {"site_id": "demo", "spec": self.spec,
                          "execution_id": "e1", "step_id": "s1"})
        self.assertTrue(Path(self.ops._blocked_path("demo")).exists())
        self.assert_code(CODE_SITE_BUSY, "site-configure",
                         {"site_id": "demo", "spec": self.spec,
                          "execution_id": "e2", "step_id": "s1"})


class CertTests(SiteOpsBase):
    def setUp(self):
        super().setUp()
        self.create_site()
        self.cert_pem, self.key_pem = generate_cert(self.root)
        self.leaf = subprocess.run(
            ["openssl", "x509", "-outform", "DER"], input=self.cert_pem.encode(),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout

    def cert_body(self, exec_id="e1", **extra):
        return {"site_id": "demo", "cert_pem": self.cert_pem, "key_pem": self.key_pem,
                "execution_id": exec_id, "step_id": "s1", **extra}

    def test_install_keeps_key_out_of_argv_results_and_state(self):
        with patch.object(PanelWeb, "_served_certificate", return_value=self.leaf):
            result = self.run_op("site-cert", self.cert_body(http_to_https=True))
        self.assertEqual(result["action"], "installed")
        setssl = self.panel.actions("SetSSL")[0]
        self.assertEqual(setssl["key"], self.key_pem)
        self.assertEqual(setssl["csr"], self.cert_pem)
        self.assertEqual(len(self.panel.actions("HttpToHttps")), 1)
        self.assertNotIn("leaf", result["certificate"])
        self.assertIn("public_key_sha256", result["certificate"])
        key_body = self.key_pem.split("-----")[2].strip()
        for argv, kwkeys in self.runner.calls:
            self.assertNotIn(key_body, " ".join(argv))
            self.assertNotIn("env", kwkeys)
        self.assertNotIn(key_body, json.dumps(result))
        for base, _, names in os.walk(self.cfg.run_dir):
            for name in names:
                content = (Path(base) / name).read_bytes()
                self.assertNotIn(key_body.encode(), content, os.path.join(base, name))
        privkey = self.panel_root / "vhost" / "cert" / "demo.example.com" / "privkey.pem"
        self.assertEqual(privkey.stat().st_mode & 0o777, 0o600)
        for base, _, names in os.walk(self.panel_root):
            for name in names:
                path = Path(base) / name
                if path == privkey:
                    continue
                self.assertNotIn(key_body.encode(), path.read_bytes(), str(path))

    def test_key_mismatch_rejected_without_echoing_pem(self):
        other_key = self.root / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-out", str(other_key)],
                       stderr=subprocess.DEVNULL, check=True)
        body = self.cert_body()
        body["key_pem"] = other_key.read_text()
        exc = self.assert_code(CODE_SITE_TLS_INVALID, "site-cert", body)
        self.assertNotIn("PRIVATE KEY", exc.message + str(exc.detail))
        self.assertEqual(self.panel.actions("SetSSL"), [])

    def test_cert_keeps_https_block_and_strips_php(self):
        with patch.object(PanelWeb, "_served_certificate", return_value=self.leaf):
            self.run_op("site-cert", self.cert_body(http_to_https=True))
        conf = self.panel.conf_path("demo.example.com").read_text()
        self.assertIn("#HTTP_TO_HTTPS_START", conf)
        self.assertIn("#HTTP_TO_HTTPS_END", conf)
        self.assertNotIn("php-cgi-00", conf)

    def test_close_to_https_removes_redirect_block(self):
        other = self.root / "cert2"
        other.mkdir()
        cert2, key2 = generate_cert(other)
        leaf2 = subprocess.run(["openssl", "x509", "-outform", "DER"], input=cert2.encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
        # 每次 install 前后各探测一次证书：旧证书 → 旧证书 → 旧证书 → 新证书
        answers = iter([self.leaf, self.leaf, self.leaf, leaf2])
        body2 = self.cert_body(exec_id="e2", http_to_https=False)
        body2["cert_pem"], body2["key_pem"] = cert2, key2
        with patch.object(PanelWeb, "_served_certificate", side_effect=lambda domain: next(answers)):
            self.run_op("site-cert", self.cert_body(http_to_https=True))
            result = self.run_op("site-cert", body2)
        self.assertEqual(result["action"], "installed")
        self.assertEqual(len(self.panel.actions("CloseToHttps")), 1)
        conf = self.panel.conf_path("demo.example.com").read_text()
        self.assertNotIn("HTTP_TO_HTTPS", conf)
        self.assertNotIn("php-cgi-00", conf)

    def test_already_served_certificate_is_unchanged(self):
        with patch.object(PanelWeb, "_served_certificate", return_value=self.leaf):
            self.run_op("site-cert", self.cert_body())
            result = self.run_op("site-cert", self.cert_body(exec_id="e2"))
        self.assertEqual(result["action"], "unchanged")
        self.assertEqual(len(self.panel.actions("SetSSL")), 1)


class VerifyTests(SiteOpsBase):
    def setUp(self):
        super().setUp()
        self.create_site()
        self.probe_result = {"status": 200, "location": "", "content_type": "text/html",
                             "body_sha256": hashlib.sha256(b"site body").hexdigest(),
                             "body_len": 9}
        self.ops = self.make_ops(probe=lambda domain, port, tls, path: dict(self.probe_result))
        p = patch.object(self.ops.web, "_domain_rows", side_effect=lambda: self.panel.domains)
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(self.ops.web, "_site_call", side_effect=self.panel.site_call)
        p.start()
        self.addCleanup(p.stop)

    def verify(self, check):
        return self.run_op("site-verify", {"site_id": "demo", "checks": [check]})

    def test_verify_ok_and_status_failure_returned_not_raised(self):
        data = self.verify({"domain": "demo.example.com", "expect_status": 200})
        self.assertTrue(data["ok"])
        self.assertEqual(data["code"], "ok")
        data = self.verify({"domain": "demo.example.com", "expect_status": 301})
        self.assertFalse(data["ok"])
        self.assertEqual(data["code"], CODE_SITE_VERIFY_FAILED)
        self.assertEqual(data["results"][0]["failures"], ["status"])

    def test_expect_location_absolute_url_matches_path(self):
        # Apache Redirect* 把相对目标渲染成绝对 URL，location 校验应按路径部分比较
        self.probe_result.update({"status": 301, "location": "https://demo.example.com/armorial"})
        data = self.verify({"domain": "demo.example.com", "expect_status": 301,
                            "expect_location": "/armorial"})
        self.assertTrue(data["ok"])
        self.probe_result["location"] = "https://demo.example.com/elsewhere"
        data = self.verify({"domain": "demo.example.com", "expect_status": 301,
                            "expect_location": "/armorial"})
        self.assertIn("location", data["results"][0]["failures"])

    def test_panel_default_page_detected(self):
        default_doc = self.root / "default.html"
        default_doc.write_bytes(b"panel default page\n")
        self.probe_result["body_sha256"] = hashlib.sha256(b"panel default page").hexdigest()
        with patch.object(site_ops, "DEFAULT_DOC", default_doc):
            data = self.verify({"domain": "demo.example.com", "expect_status": 200})
        self.assertFalse(data["ok"])
        self.assertIn("panel_default_page", data["results"][0]["failures"])


class RestoreTests(SiteOpsBase):
    def setUp(self):
        super().setUp()
        self.create_site()
        self.conf = self.panel.conf_path("demo.example.com")
        self.original = self.conf.read_text()
        result = self.run_op("site-configure",
                             {"site_id": "demo", "spec": {"routing": "static"},
                              "execution_id": "e1", "step_id": "s1"})
        self.backup_dir = result["backup_dir"]

    def restore(self, exec_id="r1", **extra):
        return self.run_op("site-restore",
                           {"site_id": "demo", "backup_dir": self.backup_dir,
                            "execution_id": exec_id, "step_id": "s1", **extra})

    def test_corrupted_backup_digest_blocks_restore(self):
        manifest = json.loads((Path(self.backup_dir) / "manifest.json").read_text())
        saved = Path(manifest["files"][0]["saved"])
        saved.write_bytes(saved.read_bytes() + b"corrupt")
        self.assert_code(CODE_SITE_RECOVERY_FAILED, "site-restore",
                         {"site_id": "demo", "backup_dir": self.backup_dir,
                          "execution_id": "r1", "step_id": "s1"})
        self.assertTrue(Path(self.ops._blocked_path("demo")).exists())

    def test_restore_clears_blocked_and_resolves_pending_intent(self):
        self.ops._write_blocked("demo", "site-configure", {"stage": "rollback"})
        journal = Path(self.ops._journal_dir("demo"))
        journal.mkdir(parents=True, exist_ok=True)
        (journal / "manual.intent.json").write_text(json.dumps({"op": "site-configure"}))
        self.assert_code(CODE_SITE_BUSY, "site-configure",
                         {"site_id": "demo", "spec": {"routing": "static"},
                          "execution_id": "e2", "step_id": "s1"})
        result = self.restore()
        self.assertEqual(result["action"], "restored")
        self.assertEqual(self.conf.read_text(), self.original)
        self.assertFalse(Path(self.ops._blocked_path("demo")).exists())
        self.assertIsNone(self.ops._journal_pending("demo"))

    def test_restore_deletes_files_created_after_backup(self):
        # 备份时不存在的文件（saved=null）：恢复语义是删除操作新建的文件，不得判为状态不一致
        payload = {"execution_id": "e9", "step_id": "s9"}
        directory = self.ops._recovery_dir(payload)
        created = self.root / "created-after.pem"
        files = self.ops._backup_files(directory, [str(created)])
        self.ops._write_manifest(directory, "demo", "demo.example.com", files)
        created.write_text("created by cert op\n")
        self.ops._write_blocked("demo", "site-cert", {"stage": "validate"})
        result = self.run_op("site-restore", {"site_id": "demo", "backup_dir": directory,
                                              "execution_id": "r2", "step_id": "s1"})
        self.assertEqual(result["action"], "restored")
        self.assertFalse(created.exists())
        self.assertFalse(Path(self.ops._blocked_path("demo")).exists())

    def test_pending_intent_blocks_mutations_but_inspect_reports_it(self):
        journal = Path(self.ops._journal_dir("demo"))
        journal.mkdir(parents=True, exist_ok=True)
        (journal / "manual.intent.json").write_text(json.dumps({"op": "site-bind"}))
        self.assert_code(CODE_SITE_BUSY, "site-configure",
                         {"site_id": "demo", "spec": {"routing": "static"},
                          "execution_id": "e2", "step_id": "s1"})
        data = self.run_op("site-inspect", {"site_id": "demo"})
        self.assertEqual(data["pending_intent"]["key"], "manual")


class RemoveTests(SiteOpsBase):
    def remove_body(self, exec_id="rm1", step="s1"):
        return {"site_id": "demo", "execution_id": exec_id, "step_id": step,
                "retirement": {"execution_id": "retire-1", "plan_digest": "digest-1"}}

    def test_remove_requires_retirement_approval(self):
        self.create_site()
        self.assert_code(CODE_SITE_APPROVAL_REQUIRED, "site-remove",
                         {"site_id": "demo", "execution_id": "rm1", "step_id": "s1"})

    def test_non_producer_remove_replay_and_id_retirement(self):
        _, root = self.create_site()
        body = self.remove_body()
        result = self.run_op("site-remove", body)
        self.assertEqual(result["action"], "removed")
        self.assertFalse(result["content_preserved"])
        self.assertFalse(os.path.lexists(root))
        self.assertTrue(Path(self.ops._retired_path("demo")).exists())
        self.assertFalse(Path(self.ops._record_path("demo")).exists())
        self.assertEqual(self.panel.sites, [])
        replay = self.run_op("site-remove", body)
        self.assertTrue(replay["replayed"])
        again = self.run_op("site-remove", self.remove_body(exec_id="rm2"))
        self.assertEqual(again["action"], "already_retired")
        self.assert_code(CODE_SITE_OWNERSHIP_CONFLICT, "site-create",
                         {"site_id": "demo", "domain": "demo.example.com",
                          "root": str(self.root / "sites" / "demo"),
                          "execution_id": "e9", "step_id": "s1"})

    def test_producer_content_change_makes_removal_unsafe(self):
        _, root = self.create_site(producer=True)
        self.panel.delete_touches_root = True
        self.assert_code(CODE_SITE_REMOVAL_UNSAFE, "site-remove", self.remove_body())
        self.assertTrue(Path(self.ops._blocked_path("demo")).exists())
        self.assertEqual((root / "index.html").read_text(), "producer output")

    def test_producer_remove_preserves_content(self):
        _, root = self.create_site(producer=True)
        result = self.run_op("site-remove", self.remove_body())
        self.assertEqual(result["action"], "removed")
        self.assertTrue(result["content_preserved"])
        self.assertEqual((root / "index.html").read_text(), "producer output")
        self.assertEqual(sorted(os.listdir(root)), ["index.html"])


class PanelResultTests(unittest.TestCase):
    def test_status_zero_accepted_and_false_rejected(self):
        self.assertTrue(site_ops._succeeded({"status": 0, "message": {"result": "ok"}}))
        self.assertFalse(site_ops._succeeded({"status": False}))
        self.assertFalse(site_ops._succeeded({"status": -1}))
        self.assertTrue(site_ops._succeeded({"siteStatus": True, "siteId": 1}))

    def test_message_extracts_return_message_result(self):
        self.assertEqual(site_ops._message({"status": -1, "message": {"result": "boom"}}), "boom")
        self.assertEqual(site_ops._message({"status": False, "msg": "bad"}), "bad")

    def test_succeeded_and_message_handle_bt_domains_shape(self):
        # 宝塔 AddDomain 返回 {"domains":[{name,status,msg}]}，没有顶层 status 键
        ok = {"domains": [{"name": "a", "status": True, "msg": "添加成功"}], "not_ssl": [], "tip": "x"}
        bad = {"domains": [{"name": "a", "status": False, "msg": "已被绑定"}]}
        self.assertTrue(site_ops._succeeded(ok))
        self.assertFalse(site_ops._succeeded(bad))
        self.assertEqual(site_ops._message(bad), "已被绑定")
        self.assertEqual(site_ops._message(ok), "")


class CliSiteParserTests(unittest.TestCase):
    def test_site_subcommand_parses_op(self):
        args = cli.build_parser().parse_args(["site", "--op", "site-inspect"])
        self.assertEqual(args.op, "site-inspect")
        self.assertIs(args.func, cli.cmd_site)


if __name__ == "__main__":
    unittest.main()
