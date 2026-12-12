from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ha_service_guard.core.config import PluginConfig
from ha_service_guard.core.errors import GuardError
from ha_service_guard.core.panel_projects import PanelProjectProvider
from ha_service_guard.core.web import ImportedCertificate, PanelWeb


class PanelWebTests(unittest.TestCase):
    def test_static_site_keeps_existing_output_and_reuses_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "sdkh/dist"
            dist.mkdir(parents=True)
            index = dist / "index.html"
            index.write_text("SDKHandler output")
            provider = PanelProjectProvider()
            config = PluginConfig(secret="test", lifecycle_root=tmp, run_dir=str(root / "run"))
            web = PanelWeb(config, provider)
            sites = []
            domains = []
            plan = {"static_sites": [{"domain": "auth.example.com", "root": str(dist)}]}

            def create(action, fields):
                self.assertEqual(action, "AddSite")
                self.assertEqual(fields["version"], "00")
                (dist / ".user.ini").write_text(f"open_basedir={dist}/:/tmp/")
                sites.append(dict(id=42, name="auth.example.com", path=str(dist), ps=fields["ps"], project_type="PHP"))
                domains.append(dict(pid=42, name="auth.example.com", port=80))
                return {"status": 0}

            with patch.object(provider, "_rows", return_value=sites), patch.object(web, "_domain_rows", return_value=domains):
                with patch.object(web, "_site_call", side_effect=create) as panel:
                    self.assertEqual(web.apply(plan, "check")["static_sites"], 1)
                    self.assertEqual(web.apply(plan, "sites")["sites"][0]["action"], "created")
                    self.assertEqual(web.apply(plan, "sites")["sites"][0]["action"], "unchanged")
                    panel.assert_called_once()
                self.assertFalse((dist / ".user.ini").exists())
                self.assertEqual(index.read_text(), "SDKHandler output")
                sites[0]["ps"] = "someone else's site"
                with self.assertRaises(GuardError):
                    web.apply(plan, "sites")

    def test_import_validates_key_and_all_certificate_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path, cert_path = root / "priv.pem", root / "cert.pem"
            subprocess.run([
                "openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1", "-subj", "/CN=auth.example.com",
                "-addext", "subjectAltName=DNS:*.example.com", "-keyout", key_path, "-out", cert_path,
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            spec = {"fullchain": str(cert_path), "private_key": str(key_path), "domains": ["auth.example.com"]}
            imported = ImportedCertificate(spec)
            imported.check_domains(["ha.example.com", "auth.example.com"])
            for invalid in ("example.com", "deep.auth.example.com"):
                with self.assertRaises(GuardError):
                    imported.check_domains([invalid])
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-out", key_path], stderr=subprocess.DEVNULL, check=True)
            with self.assertRaises(GuardError):
                ImportedCertificate(spec)

    def test_batch_groups_aliases_and_rejects_competing_certificates(self):
        class Certificate:
            def __init__(self, domains):
                self.domains = domains

            def check_domains(self, aliases):
                self.aliases = aliases

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            provider = PanelProjectProvider()
            web = PanelWeb(PluginConfig(secret="test", lifecycle_root=tmp), provider)
            registered = dict(id=42, name="auth.example.com", project_type="PHP", path=str(dist),
                              ps=web.lifecycle._marker("auth.example.com", str(dist)))
            aliases = ["auth.example.com", "alias.example.com"]
            bindings = [dict(pid=42, name=name, port=80) for name in aliases]
            with patch.object(provider, "_rows", return_value=[registered]), patch.object(web, "_domain_rows", return_value=bindings):
                item = Certificate(aliases)
                result = web._ssl_targets([item])
                self.assertEqual(len(result), 1)
                self.assertEqual(item.aliases, sorted(aliases))
                with self.assertRaises(GuardError):
                    web._ssl_targets([Certificate([name]) for name in aliases])
