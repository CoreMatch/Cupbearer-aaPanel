from __future__ import annotations

import re
import subprocess

from .errors import CODE_INCOMPATIBLE, CODE_INVALID_REQUEST, CODE_SITE_POLICY_DENIED, GuardError
from .site_caps import DEFAULT_APACHECTL

# typed 配置只写入带站点 ID 的 owned marker 块；块外内容一律保留。
_SITE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_PATH_RE = re.compile(r"/[A-Za-z0-9_/+.\-]+")
_ROUTE_RE = re.compile(r"/[A-Za-z0-9_\-/]*")
_INDEX_RE = re.compile(r"[A-Za-z0-9_.-]+")
_VHOST_RE = re.compile(r"<VirtualHost\s+([^>]*)>(.*?)</VirtualHost>", re.IGNORECASE | re.DOTALL)
_CONFLICT_RE = re.compile(
    r"^\s*(RewriteEngine|RewriteCond|RewriteRule|ProxyPass|ProxyPassMatch|"
    r"RedirectMatch|Redirect|SetHandler|AddHandler)\b(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
# 面板 apacheAdd/SetSSL/AddDomain 等构造器每次生成 conf 都注入 php-cgi-00 处理块。
# 仅严格匹配面板默认 PHP-00 模板；自定义 handler（如 php-cgi-74）仍视为冲突。
_PANEL_PHP_RE = re.compile(
    r"[ \t]*#PHP[ \t]*\n"
    r"[ \t]*<FilesMatch\s+\\\.php\$>[ \t]*\n"
    r'[ \t]*SetHandler\s+"proxy:unix:/tmp/php-cgi-00\.sock\|fcgi://localhost"[ \t]*\n'
    r"[ \t]*</FilesMatch>[ \t]*\n?"
)
# HttpToHttps 注入的标准强制跳转块：内容逐字匹配（容忍缩进差异），被改动则不豁免。
_PANEL_HTTPS_RE = re.compile(
    r"[ \t]*#HTTP_TO_HTTPS_START[ \t]*\n"
    r"[ \t]*<IfModule\s+mod_rewrite\.c>[ \t]*\n"
    r"[ \t]*RewriteEngine\s+on[ \t]*\n"
    r"[ \t]*RewriteCond\s+%\{SERVER_PORT\}\s+!\^443\$[ \t]*\n"
    r"[ \t]*RewriteRule\s+\(\.\*\)\s+https://%\{SERVER_NAME\}\$1\s+\[L,R=301\][ \t]*\n"
    r"[ \t]*</IfModule>[ \t]*\n"
    r"[ \t]*#HTTP_TO_HTTPS_END[ \t]*\n?"
)


def valid_site_id(site_id):
    if not isinstance(site_id, str) or not _SITE_ID_RE.fullmatch(site_id):
        raise GuardError(CODE_INVALID_REQUEST, "无效的站点 ID")
    return site_id


def _owned_re(site_id):
    escaped = re.escape(valid_site_id(site_id))
    return re.compile(
        r"^[ \t]*# BEGIN HA-MANAGED " + escaped + r"[ \t]*\n.*?"
        r"^[ \t]*# END HA-MANAGED " + escaped + r"[ \t]*\n?",
        re.MULTILINE | re.DOTALL,
    )


def strip_owned_block(text, site_id):
    return _owned_re(site_id).sub("", text)


def has_owned_block(text, site_id):
    return _owned_re(site_id).search(text) is not None


def _directives(body, names):
    pattern = re.compile(r"^\s*(" + "|".join(names) + r")\b\s*(.*)$", re.IGNORECASE | re.MULTILINE)
    return [(m.group(1), m.group(2).strip()) for m in pattern.finditer(body)]


def parse_vhosts(text):
    """只读解析每个 VirtualHost 的有效配置；不执行任何面板构造器。"""
    vhosts = []
    for match in _VHOST_RE.finditer(text):
        header, body = match.group(1), match.group(2)
        ports = sorted({int(port) for port in re.findall(r":(\d+)", header)})
        names = _directives(body, ["ServerName"])
        aliases = _directives(body, ["ServerAlias"])
        roots = _directives(body, ["DocumentRoot"])
        vhosts.append({
            "ports": ports,
            "server_name": names[0][1].strip('"') if names else "",
            "aliases": [name.strip('"') for _, value in aliases for name in value.split()],
            "document_root": roots[0][1].strip('"') if roots else "",
            "allow_override": [value for _, value in _directives(body, ["AllowOverride"])],
            "handlers": ["{} {}".format(name, value) for name, value in
                         _directives(body, ["AddHandler", "SetHandler", "Action"])],
            "rewrites": [value for _, value in _directives(body, ["RewriteRule"])],
            "redirects": ["{} {}".format(name, value) for name, value in
                          _directives(body, ["Redirect", "RedirectMatch"])],
            "includes": [value for _, value in _directives(body, ["Include", "IncludeOptional"])],
            "ssl": bool(re.search(r"^\s*SSLEngine\s+on\b", body, re.IGNORECASE | re.MULTILINE)),
        })
    return vhosts


def strip_panel_php(text):
    """剥除面板注入的默认 php-cgi-00 处理块；其他 PHP handler 原样保留。"""
    return _PANEL_PHP_RE.sub("", text)


def strip_panel_https_redirect(text):
    """剥除面板 HttpToHttps 注入的标准强制跳转块（内容必须逐字匹配）。"""
    return _PANEL_HTTPS_RE.sub("", text)


def unmanaged_conflicts(text, site_id):
    """owned 块之外的 rewrite/proxy/redirect/handler 一律视为不兼容，阻止而非覆盖。

    面板默认 php-cgi-00 块与标准 HttpToHttps 跳转块属于面板固有产物，予以豁免。
    """
    stripped = strip_owned_block(text, site_id)
    stripped = strip_panel_php(stripped)
    stripped = strip_panel_https_redirect(stripped)
    conflicts = []
    for match in _CONFLICT_RE.finditer(stripped):
        line = (match.group(1) + " " + match.group(2)).strip()
        conflicts.append(line[:200])
    return conflicts[:20]


def _local_path(value, what):
    if (not isinstance(value, str) or not _ROUTE_RE.fullmatch(value)
            or ".." in value or value.startswith("//")):
        raise GuardError(CODE_SITE_POLICY_DENIED, "仅允许本地路径: " + what)
    return value


def render_block(site_id, root, spec):
    """把 typed 规格渲染成 owned marker 块；拒绝任何越界或动态执行语义。"""
    valid_site_id(site_id)
    if not isinstance(root, str) or not _PATH_RE.fullmatch(root) or ".." in root:
        raise GuardError(CODE_INVALID_REQUEST, "无效的站点根目录")
    routing = spec.get("routing", "static")
    if routing not in ("static", "spa"):
        raise GuardError(CODE_INVALID_REQUEST, "routing 仅支持 static 或 spa")
    index = spec.get("index", "index.html")
    if not isinstance(index, str) or not _INDEX_RE.fullmatch(index):
        raise GuardError(CODE_INVALID_REQUEST, "无效的索引文件")
    redirects = spec.get("redirects") or []
    for item in redirects:
        _local_path(item.get("path"), "redirect path")
        _local_path(item.get("target"), "redirect target")
    routes = []
    excludes = ["/api/", "/assets/"]
    if routing == "spa":
        routes = list(spec.get("spa_routes") or [])
        if not routes:
            raise GuardError(CODE_INVALID_REQUEST, "SPA 必须显式声明导航路由")
        for route in routes:
            _local_path(route, "spa route")
        if len(set(routes)) != len(routes):
            raise GuardError(CODE_INVALID_REQUEST, "SPA 路由重复")
        raw_excludes = spec.get("spa_excludes")
        if raw_excludes is not None:
            excludes = list(raw_excludes)
        for prefix in excludes:
            _local_path(prefix, "spa exclude")
        if not excludes:
            raise GuardError(CODE_INVALID_REQUEST, "SPA 必须排除 API/asset 前缀")

    lines = [
        "# BEGIN HA-MANAGED " + site_id,
        # AllowOverride 只在 Directory/.htaccess 上下文合法，必须只出现在 <Directory> 内，
        # 否则 apachectl -t 报 AH00526（AllowOverride not allowed in <VirtualHost> context）。
        '    <Directory "' + root + '">',
        "        Options -Indexes -ExecCGI",
        "        AllowOverride None",
        "        Require all granted",
        '        <FilesMatch "^(\\.htaccess|\\.user\\.ini)$">',
        "            Require all denied",
        "        </FilesMatch>",
        "    </Directory>",
        "    DirectoryIndex " + index,
    ]
    for item in redirects:
        lines.append("    RedirectMatch 301 ^" + re.escape(item["path"]) + "$ " + item["target"])
    if routing == "spa":
        lines.append("    RewriteEngine On")
        for prefix in excludes:
            lines.append("    RewriteCond %{REQUEST_URI} !^" + re.escape(prefix))
        lines.append("    RewriteCond %{REQUEST_FILENAME} !-f")
        lines.append("    RewriteCond %{REQUEST_FILENAME} !-d")
        alternation = "|".join(re.escape(route.strip("/")) for route in routes)
        lines.append("    RewriteRule ^/(?:" + alternation + ")/?$ /" + index + " [L]")
    lines.append("# END HA-MANAGED " + site_id)
    return "\n".join(lines) + "\n"


def replace_owned_block(text, site_id, block):
    """替换本站点 owned 块并插入到每个 VirtualHost（HTTP 与 HTTPS）末尾。"""
    stripped = strip_owned_block(text, site_id)
    if not re.search(r"</VirtualHost>", stripped, re.IGNORECASE):
        raise GuardError(CODE_INCOMPATIBLE, "站点缺少 Apache VirtualHost 配置")
    return re.sub(
        r"(?im)^[ \t]*</VirtualHost>",
        lambda match: block + match.group(0),
        stripped,
    )


def bounded_diagnostic(data, limit=400):
    """有界且净化过的诊断输出；绝不回显调用者输入或密钥材料。"""
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    text = re.sub(r"[^\x20-\x7e\n\t]", "", str(data or ""))
    return text[-limit:]


class ApacheControl:
    """apachectl 的 typed 封装：只允许 -v/-t/-M/graceful，绝不接收任意文本。"""

    def __init__(self, apachectl=DEFAULT_APACHECTL, runner=subprocess.run, service_reload=None):
        self.apachectl = apachectl
        self.runner = runner
        self.service_reload = service_reload

    def _run(self, args):
        try:
            return self.runner(
                [self.apachectl, *args],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            raise GuardError(CODE_INCOMPATIBLE, "无法执行 apachectl") from None

    def configtest(self):
        out = self._run(["-t"])
        if out.returncode != 0:
            raise GuardError(CODE_INCOMPATIBLE, "Apache 配置校验失败",
                             detail=bounded_diagnostic(out.stderr))

    def reload(self):
        if self.service_reload is not None:
            try:
                self.service_reload()
                return "panel"
            except Exception:  # noqa: BLE001
                pass
        out = self._run(["graceful"])
        if out.returncode != 0:
            raise GuardError(CODE_INCOMPATIBLE, "Apache graceful reload 失败",
                             detail=bounded_diagnostic(out.stderr))
        return "apachectl"

    def modules(self):
        out = self._run(["-M"])
        if out.returncode != 0:
            return []
        text = out.stdout.decode("utf-8", errors="replace") if isinstance(out.stdout, bytes) else str(out.stdout)
        return sorted(set(re.findall(r"(\w+_module)", text)))
