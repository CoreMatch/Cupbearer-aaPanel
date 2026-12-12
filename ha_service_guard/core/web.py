from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from .errors import CODE_INCOMPATIBLE, CODE_INVALID_REQUEST, GuardError
from .launchers import PanelLauncher
from .lifecycle import ProjectLifecycle
from .lock import ProjectLock


def domain_name(value):
    if not isinstance(value, str):
        raise GuardError(CODE_INVALID_REQUEST, "域名必须是字符串")
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        raise GuardError(CODE_INVALID_REQUEST, "无效的域名")
    return value


def certificate_covers(pattern, domain):
    pattern = pattern.lower()
    if pattern.startswith("*."):
        return domain.partition(".")[2] == pattern[2:]
    return pattern == domain


def read_pem(path):
    if not isinstance(path, str) or not os.path.isabs(path):
        raise GuardError(CODE_INVALID_REQUEST, "证书和私钥必须使用面板主机上的绝对路径")
    with open(path, "rb") as stream:
        pem = stream.read(1024 * 1024 + 1)
    if not pem or len(pem) > 1024 * 1024:
        raise GuardError(CODE_INVALID_REQUEST, "无效的 PEM 文件长度")
    return pem


def openssl(data, *args):
    output = subprocess.run(
        ["openssl", *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
    )
    if output.returncode != 0:
        raise ValueError("OpenSSL rejected the PEM")
    return output.stdout


class ImportedCertificate:
    def __init__(self, spec):
        self.domains = [domain_name(name) for name in spec["domains"]]
        if not self.domains or len(self.domains) != len(set(self.domains)):
            raise GuardError(CODE_INVALID_REQUEST, "证书必须绑定至少一个域名，且域名不能重复")
        try:
            self.fullchain = read_pem(spec["fullchain"])
            self.private_key = read_pem(spec["private_key"])
            cert_public = openssl(self.fullchain, "x509", "-pubkey", "-noout")
            key_public = openssl(self.private_key, "pkey", "-passin", "pass:", "-pubout")
            if cert_public != key_public:
                raise ValueError("certificate key mismatch")
            info = openssl(self.fullchain, "x509", "-noout", "-dates", "-ext", "subjectAltName").decode("ascii")
            dates = dict(re.findall(r"^(notBefore|notAfter)=(.+)$", info, re.MULTILINE))
            if not ssl.cert_time_to_seconds(dates["notBefore"]) <= time.time() < ssl.cert_time_to_seconds(dates["notAfter"]):
                raise ValueError("certificate outside validity period")
            self.names = re.findall(r"DNS:([^,\s]+)", info)
            self.leaf = openssl(self.fullchain, "x509", "-outform", "DER")
        except (OSError, subprocess.TimeoutExpired, UnicodeError, KeyError, TypeError, ValueError):
            raise GuardError(CODE_INVALID_REQUEST, "无法导入证书，请检查 PEM、私钥匹配、有效期和 SAN") from None
        self.check_domains(self.domains)

    def check_domains(self, domains):
        for domain in domains:
            if any(certificate_covers(pattern, domain) for pattern in self.names):
                try:
                    openssl(self.fullchain, "x509", "-noout", "-checkhost", domain)
                    continue
                except ValueError:
                    pass
            raise GuardError(CODE_INVALID_REQUEST, "证书 SAN 未覆盖域名 " + domain)



class PanelWeb:
    def __init__(self, config, provider):
        self.config = config
        self.provider = provider
        self.lifecycle = ProjectLifecycle(config, provider)

    def _root(self):
        path = self.config.lifecycle_root
        if not self.config.secret or not os.path.isabs(path) or os.path.realpath(path) == "/":
            raise GuardError(CODE_INCOMPATIBLE, "面板站点管理未启用")
        return Path(path).resolve()

    def _site_spec(self, spec):
        domain = domain_name(spec["domain"])
        raw = spec["root"]
        path = Path(raw)
        root = self._root()
        if (not re.fullmatch(r"/[A-Za-z0-9_/+.\-]+", raw) or path.resolve() != path
                or path == root or root not in path.parents):
            raise GuardError(CODE_INVALID_REQUEST, "静态站点根目录必须是部署根目录下的实际子目录")
        return domain, path

    def _domain_rows(self):
        return self.provider._public().M("domain").field("pid,name,port").select()

    def _site_row(self, domain, path):
        rows = [row for row in self.provider._rows() if row.get("name") == domain]
        for row in rows:
            if (row.get("path") != str(path) or str(row.get("project_type", "")).lower() not in ("php", "static", "html")
                    or not hmac.compare_digest(str(row.get("ps", "")), self.lifecycle._marker(domain, str(path)))):
                raise GuardError(CODE_INVALID_REQUEST, "同名站点未由 Cupbearer 管理或根目录已变更: " + domain)
        if len(rows) > 1:
            raise GuardError(CODE_INVALID_REQUEST, "面板站点不唯一: " + domain)
        bindings = {int(row["pid"]) for row in self._domain_rows() if row["name"] == domain}
        if bindings and (not rows or bindings != {int(rows[0]["id"])}):
            raise GuardError(CODE_INVALID_REQUEST, "域名已绑定其他面板项目: " + domain)
        return rows[0] if rows else None

    def _site_model(self):
        public = self.provider._public()
        try:
            from panel_site_v2 import panelSite
        except ImportError:
            from panelSite import panelSite
        return public, panelSite

    def _site_call(self, action, fields):
        public, model = self._site_model()
        to_args = getattr(public, "to_dict_obj", None)
        if callable(to_args):
            args = to_args(fields)
        else:
            args = public.dict_obj()
            for key, value in fields.items():
                setattr(args, key, value)
        with redirect_stdout(sys.stderr):
            return getattr(model(), action)(args)

    def _ensure_site(self, domain, path):
        existing = self._site_row(domain, path)
        if existing:
            return {"domain": domain, "action": "unchanged", "panel_id": existing["id"]}

        # Some panel versions add placeholder files even for static sites. The
        # producer owns this directory, so remove only files created by AddSite.
        if os.path.lexists(path / ".user.ini"):
            raise GuardError(CODE_INVALID_REQUEST, "静态根目录已有 .user.ini，请选择产物专用目录: " + domain)
        templates = {
            path / ".user.ini": ("open_basedir=" + str(path) + "/:/tmp/").encode(),
            path / "index.html": Path("data/defaultDoc.html"),
            path / "404.html": Path("data/404.html"),
            path / "502.html": Path("data/502.html"),
        }
        default_files = list(templates)
        absent = [file for file in default_files if not os.path.lexists(file)]
        result = self._site_call("AddSite", {
            "webname": json.dumps({"domain": domain, "domainlist": [], "count": 0}),
            "path": str(path), "type": "", "version": "00", "port": "80",
            "ps": self.lifecycle._marker(domain, str(path)), "project_type": "PHP",
            "ftp": "false", "sql": "false", "codeing": "utf8",
            "ssl_auto": 0, "set_ssl": "0", "force_ssl": 0,
            "is_create_default_file": False, "redirect": "",
        })
        message = (result.get("message") or result.get("msg")) if isinstance(result, dict) else None
        created = self._site_row(domain, path)
        if not isinstance(result, dict) or not created or not (
            result.get("siteStatus") is True or PanelLauncher._succeeded(result)
        ):
            raise GuardError(CODE_INCOMPATIBLE, "面板创建静态站点失败: " + domain + " " + str(message or ""))
        for file in absent:
            template = templates[file]
            if isinstance(template, Path):
                if not template.is_file():
                    continue
                template = template.read_bytes()
            if file.is_file() and not file.is_symlink() and file.read_bytes().strip() == template.strip():
                if file.name == ".user.ini":
                    subprocess.run(["chattr", "-i", str(file)], capture_output=True, check=False, timeout=10)
                file.unlink()
        return {"domain": domain, "action": "created", "panel_id": created["id"]}

    def _ssl_targets(self, certificates):
        sites = {int(row["id"]): row for row in self.provider._rows()}
        bindings = {}
        for row in self._domain_rows():
            if str(row.get("port")) in ("80", "443"):
                bindings.setdefault(row["name"], set()).add(int(row["pid"]))

        targets = {}
        for item in certificates:
            for domain in item.domains:
                matches = bindings.get(domain, set())
                if len(matches) != 1 or next(iter(matches)) not in sites:
                    raise GuardError(CODE_INVALID_REQUEST, "域名没有唯一的面板站点: " + domain)
                site_id = next(iter(matches))
                if site_id in targets and targets[site_id] is not item:
                    raise GuardError(CODE_INVALID_REQUEST, "同一站点应使用覆盖所有别名的一张证书: " + domain)
                targets[site_id] = item

        output = []
        for site_id, item in targets.items():
            row = sites[site_id]
            name = row["name"]
            kind = str(row.get("project_type", "")).lower()
            if kind in ("go", "golang"):
                cfg = self.provider._parse_config(row)
                executable = self.provider._to_project(row, cfg).exe
                self.lifecycle._validate(name, executable)
                self.lifecycle._lookup(name, executable)
                prefix = "go_"
            else:
                self._site_spec({"domain": name, "root": row["path"]})
                self._site_row(name, Path(row["path"]))
                prefix = ""
            aliases = sorted(domain_name(domain) for domain, ids in bindings.items() if site_id in ids)
            item.check_domains(aliases)
            output.append((name, prefix, item, aliases))
        return output

    @staticmethod
    def _served_certificate(domain):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection(("127.0.0.1", 443), timeout=2) as connection:
                with context.wrap_socket(connection, server_hostname=domain) as secure:
                    return secure.getpeercert(binary_form=True)
        except OSError:
            return None

    def _install_ssl(self, name, prefix, item, aliases):
        vhost = Path("/www/server/panel/vhost")
        site_file = vhost / "nginx" / (prefix + name + ".conf")
        cert_dir = vhost / "cert" / name
        if not site_file.is_file():
            raise GuardError(CODE_INCOMPATIBLE, "站点必须先具备 Nginx 配置: " + name)
        # Existing certificate/renewal state belongs to the panel's operator.
        # A failed previous install may be retried with the same input.
        existing = cert_dir / "fullchain.pem"
        if str(existing) in site_file.read_text() and all(
            self._served_certificate(domain) == item.leaf for domain in aliases
        ):
            return {"site": name, "domains": aliases, "action": "unchanged"}
        if existing.is_file() and existing.read_bytes().strip() != item.fullchain.strip():
            raise GuardError(CODE_INVALID_REQUEST, "站点已配置其他证书: " + name)
        if Path("/etc/letsencrypt/renewal", name + ".conf").exists():
            raise GuardError(CODE_INVALID_REQUEST, "站点已由 ACME 续期管理: " + name)

        ssl_files = [
            site_file, vhost / "apache" / (prefix + name + ".conf"),
            existing, cert_dir / "privkey.pem",
        ]
        with tempfile.TemporaryDirectory(dir=self.config.run_dir) as temp:
            backup = Path(temp)
            for index, file in enumerate(ssl_files):
                if file.is_symlink():
                    raise GuardError(CODE_INCOMPATIBLE, "面板证书或配置路径是符号链接: " + name)
                if file.is_file():
                    shutil.copy2(file, backup / str(index))
            try:
                self._deploy_ssl(name, prefix, item)
                key_file = ssl_files[-1]
                if key_file.is_file():
                    os.chmod(key_file, 0o600)
                self.provider._public().serviceReload()
                for _ in range(8):
                    remaining = [domain for domain in aliases if self._served_certificate(domain) != item.leaf]
                    if not remaining and str(existing) in site_file.read_text():
                        return {"site": name, "domains": aliases, "action": "installed"}
                    time.sleep(1)
                raise GuardError(CODE_INCOMPATIBLE, "HTTPS 未使用导入的证书: " + ", ".join(remaining or aliases))
            except Exception:
                for index, file in enumerate(ssl_files):
                    saved = backup / str(index)
                    if saved.is_file():
                        shutil.copy2(saved, file)
                    else:
                        file.unlink(missing_ok=True)
                self.provider._public().serviceReload()
                raise

    @staticmethod
    def _deploy_ssl(name, prefix, item):
        # The native SSL manager uses a vhost prefix to locate Go projects.
        from mod.base.web_conf.ssl import RealSSLManger
        mask = os.umask(0o077)
        try:
            with open(os.devnull, "w") as discard, redirect_stdout(discard), redirect_stderr(discard):
                failure = RealSSLManger(prefix).set_site_ssl_conf(name, {
                    "fullchain": item.fullchain.decode("ascii"),
                    "privkey": item.private_key.decode("ascii"),
                })
        except Exception:
            raise GuardError(CODE_INCOMPATIBLE, "面板证书接口执行失败: " + name) from None
        finally:
            os.umask(mask)
        if failure:
            raise GuardError(CODE_INCOMPATIBLE, "面板未能应用证书: " + name)

    def apply(self, plan, phase):
        self._root()
        sites = [self._site_spec(spec) for spec in plan.get("static_sites", [])]
        if len({domain for domain, _ in sites}) != len(sites):
            raise GuardError(CODE_INVALID_REQUEST, "静态站点域名重复")
        certificates = [ImportedCertificate(spec) for spec in plan.get("certificates", [])]
        domains = [domain for item in certificates for domain in item.domains]
        if len(domains) != len(set(domains)):
            raise GuardError(CODE_INVALID_REQUEST, "一个域名只能绑定一张证书")

        with ProjectLock(os.path.join(self.config.lock_dir, ".web.lock")):
            for domain, path in sites:
                self._site_row(domain, path)
            if phase == "check":
                return {"static_sites": len(sites), "certificate_domains": len(domains)}
            if phase == "sites":
                return {"sites": [self._ensure_site(domain, path) for domain, path in sites]}
            return {"certificates": [self._install_ssl(*args) for args in self._ssl_targets(certificates)]}
