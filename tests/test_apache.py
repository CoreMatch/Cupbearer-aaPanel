import subprocess
import unittest

from ha_service_guard.core import apache
from ha_service_guard.core.errors import GuardError

ROOT = "/www/wwwroot/demo"


def conf_for(body_http="", body_https=None, ssl=True):
    https = body_http if body_https is None else body_https
    return (
        "<VirtualHost *:80>\n"
        "    ServerName demo.example.com\n"
        '    DocumentRoot "' + ROOT + '"\n'
        + body_http +
        "</VirtualHost>\n"
        "<VirtualHost *:443>\n"
        "    ServerName demo.example.com\n"
        '    DocumentRoot "' + ROOT + '"\n'
        + ("    SSLEngine on\n" if ssl else "")
        + https +
        "</VirtualHost>\n"
    )


class StubRunner:
    def __init__(self, results=None):
        self.calls = []
        self.results = results or {}

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        code, stdout, stderr = self.results.get(argv[-1], (0, b"", b""))
        return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=stderr)


class BlockTests(unittest.TestCase):
    def test_static_block_hardens_directory_without_rewrite(self):
        block = apache.render_block("demo", ROOT, {"routing": "static"})
        self.assertIn("# BEGIN HA-MANAGED demo", block)
        self.assertIn("# END HA-MANAGED demo", block)
        self.assertIn("AllowOverride None", block)
        self.assertIn("Options -Indexes -ExecCGI", block)
        self.assertIn("Require all denied", block)
        self.assertIn("DirectoryIndex index.html", block)
        self.assertNotIn("RewriteRule", block)
        self.assertNotIn("ProxyPass", block)

    def test_allow_override_only_inside_directory(self):
        # Apache 2.4 中 AllowOverride 在 <VirtualHost> 上下文非法（AH00526），
        # owned 块里只允许出现在 <Directory> 内部。
        for spec in ({"routing": "static"}, {"routing": "spa", "spa_routes": ["/app"]}):
            block = apache.render_block("demo", ROOT, spec)
            inside = False
            for line in block.splitlines():
                stripped = line.strip()
                if stripped.startswith("<Directory"):
                    inside = True
                elif stripped.startswith("</Directory>"):
                    inside = False
                elif stripped.startswith("AllowOverride"):
                    self.assertTrue(inside, "AllowOverride 出现在 <Directory> 之外: %r" % line)

    def test_spa_block_requires_routes_and_excludes(self):
        block = apache.render_block("demo", ROOT, {
            "routing": "spa", "spa_routes": ["/app", "/settings"],
        })
        self.assertIn("RewriteCond %{REQUEST_FILENAME} !-f", block)
        self.assertIn("RewriteCond %{REQUEST_FILENAME} !-d", block)
        self.assertIn("!^/api/", block)
        self.assertIn("!^/assets/", block)
        self.assertIn("RewriteRule ^/(?:app|settings)/?$ /index.html [L]", block)
        with self.assertRaises(GuardError):
            apache.render_block("demo", ROOT, {"routing": "spa"})
        with self.assertRaises(GuardError):
            apache.render_block("demo", ROOT, {"routing": "spa", "spa_routes": ["/app"],
                                               "spa_excludes": []})

    def test_render_rejects_external_or_traversal_values(self):
        bad_specs = [
            {"redirects": [{"path": "/old", "target": "https://evil.example.com/"}]},
            {"redirects": [{"path": "/old", "target": "//evil.example.com/"}]},
            {"redirects": [{"path": "/../etc", "target": "/x"}]},
            {"index": "../index.html"},
            {"routing": "proxy"},
            {"routing": "spa", "spa_routes": ["/app", "/app"]},
        ]
        for spec in bad_specs:
            with self.assertRaises(GuardError, msg=str(spec)):
                apache.render_block("demo", ROOT, spec)
        for site_id in ("../evil", "a b", "", "a\n# END"):
            with self.assertRaises(GuardError):
                apache.render_block(site_id, ROOT, {})
        with self.assertRaises(GuardError):
            apache.render_block("demo", "/www/wwwroot/../etc", {})

    def test_local_redirects_render_as_301(self):
        block = apache.render_block("demo", ROOT, {
            "redirects": [{"path": "/old", "target": "/new"}],
        })
        self.assertIn("RedirectMatch 301 ^/old$ /new", block)


class ReplaceTests(unittest.TestCase):
    def test_replace_inserts_into_http_and_https_vhosts(self):
        text = conf_for()
        block = apache.render_block("demo", ROOT, {})
        updated = apache.replace_owned_block(text, "demo", block)
        self.assertEqual(updated.count("# BEGIN HA-MANAGED demo"), 2)
        self.assertEqual(updated.count("# END HA-MANAGED demo"), 2)
        for part in updated.split("</VirtualHost>")[:2]:
            self.assertIn("# BEGIN HA-MANAGED demo", part)
        # 幂等：重复替换不叠加
        again = apache.replace_owned_block(updated, "demo", block)
        self.assertEqual(again, updated)

    def test_replace_preserves_unrelated_lines(self):
        text = conf_for("    CustomLog /var/log/demo.log combined\n")
        block = apache.render_block("demo", ROOT, {})
        updated = apache.replace_owned_block(text, "demo", block)
        self.assertIn("CustomLog /var/log/demo.log combined", updated)
        self.assertIn("ServerName demo.example.com", updated)

    def test_replace_requires_virtualhost(self):
        with self.assertRaises(GuardError):
            apache.replace_owned_block("# nothing here\n", "demo", "block\n")

    def test_strip_only_removes_own_block(self):
        text = conf_for()
        text = apache.replace_owned_block(text, "demo", apache.render_block("demo", ROOT, {}))
        text = apache.replace_owned_block(text, "other", apache.render_block("other", ROOT, {}))
        stripped = apache.strip_owned_block(text, "demo")
        self.assertFalse(apache.has_owned_block(stripped, "demo"))
        self.assertTrue(apache.has_owned_block(stripped, "other"))


class ParseTests(unittest.TestCase):
    def test_parse_vhosts_reports_effective_state(self):
        text = conf_for(
            "    ServerAlias www.demo.example.com alt.demo.example.com\n"
            "    AllowOverride All\n"
            "    AddHandler application/x-httpd-php .php\n"
            "    Include /www/server/panel/vhost/rewrite/demo.conf\n"
        )
        vhosts = apache.parse_vhosts(text)
        self.assertEqual(len(vhosts), 2)
        http, https = vhosts
        self.assertEqual(http["ports"], [80])
        self.assertEqual(https["ports"], [443])
        self.assertTrue(https["ssl"])
        self.assertFalse(http["ssl"])
        self.assertEqual(http["server_name"], "demo.example.com")
        self.assertEqual(http["aliases"], ["www.demo.example.com", "alt.demo.example.com"])
        self.assertEqual(http["document_root"], ROOT)
        self.assertEqual(http["allow_override"], ["All"])
        self.assertIn("AddHandler application/x-httpd-php .php", http["handlers"])
        self.assertIn("/www/server/panel/vhost/rewrite/demo.conf", http["includes"])

    def test_unmanaged_conflicts_detected_outside_owned_block(self):
        text = conf_for("    RewriteEngine On\n    ProxyPass /api http://127.0.0.1:8080/\n"
                        "    SetHandler application/x-httpd-php\n")
        conflicts = apache.unmanaged_conflicts(text, "demo")
        self.assertTrue(any(c.startswith("RewriteEngine") for c in conflicts))
        self.assertTrue(any(c.startswith("ProxyPass") for c in conflicts))
        self.assertTrue(any(c.startswith("SetHandler") for c in conflicts))

    def test_owned_spa_rewrites_are_not_conflicts(self):
        text = conf_for()
        block = apache.render_block("demo", ROOT, {"routing": "spa", "spa_routes": ["/app"]})
        text = apache.replace_owned_block(text, "demo", block)
        self.assertEqual(apache.unmanaged_conflicts(text, "demo"), [])


class ControlTests(unittest.TestCase):
    def test_configtest_failure_detail_is_bounded(self):
        runner = StubRunner({"-t": (1, b"", b"x" * 5000 + b"\x00\xff")})
        control = apache.ApacheControl("/fake/apachectl", runner=runner)
        with self.assertRaises(GuardError) as ctx:
            control.configtest()
        self.assertEqual(ctx.exception.code, "incompatible")
        self.assertLessEqual(len(ctx.exception.detail), 400)
        self.assertNotIn("\x00", ctx.exception.detail)
        self.assertEqual(runner.calls, [["/fake/apachectl", "-t"]])

    def test_reload_prefers_panel_service_then_falls_back(self):
        runner = StubRunner()
        calls = []

        def panel_reload():
            calls.append("panel")

        control = apache.ApacheControl("/fake/apachectl", runner=runner, service_reload=panel_reload)
        self.assertEqual(control.reload(), "panel")
        self.assertEqual(calls, ["panel"])
        self.assertEqual(runner.calls, [])

        def broken_reload():
            raise RuntimeError("panel reload failed")

        control = apache.ApacheControl("/fake/apachectl", runner=runner, service_reload=broken_reload)
        self.assertEqual(control.reload(), "apachectl")
        self.assertEqual(runner.calls, [["/fake/apachectl", "graceful"]])

    def test_graceful_failure_raises(self):
        runner = StubRunner({"graceful": (1, b"", b"busy")})
        control = apache.ApacheControl("/fake/apachectl", runner=runner)
        with self.assertRaises(GuardError):
            control.reload()

    def test_modules_parsed_and_deduplicated(self):
        output = b"Loaded Modules:\n rewrite_module (shared)\n ssl_module (shared)\n rewrite_module (shared)\n"
        runner = StubRunner({"-M": (0, output, b"")})
        control = apache.ApacheControl("/fake/apachectl", runner=runner)
        self.assertEqual(control.modules(), ["rewrite_module", "ssl_module"])

    def test_runner_oserror_maps_to_incompatible(self):
        def broken(argv, **kwargs):
            raise OSError("missing binary")

        control = apache.ApacheControl("/fake/apachectl", runner=broken)
        with self.assertRaises(GuardError) as ctx:
            control.configtest()
        self.assertEqual(ctx.exception.code, "incompatible")


if __name__ == "__main__":
    unittest.main()
