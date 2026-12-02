import asyncio
import os
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading
from app.core.scanner import WebScanner
from app.core.database import get_latest_scan_findings

class MockVulnerableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
            self.send_header("X-Powered-By", "PHP/7.4.3")
            # Set-Cookie without Secure and HttpOnly
            self.send_header("Set-Cookie", "session_id=12345; Path=/")
            # CORS wildcard
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            html_body = """
            <!DOCTYPE html>
            <html>
            <head><title>Mock Vulnerable Portal</title></head>
            <body>
                <h1>Internal Web Portal</h1>
                <a href="/dashboard">Dashboard</a>
                <a href="/admin/settings">Admin Settings</a>
                <script src="/static/app.js"></script>
            </body>
            </html>
            """
            self.wfile.write(html_body.encode("utf-8"))

        elif self.path == "/static/app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            js_body = """
            const api_config = {
                endpoint: "/api/v1/auth/login",
                aws_token: "AKIAIOSFODNN7EXAMPLE",
                stripe_key: "__STRIPE_FIXTURE__"
            };
            window.addEventListener('message', function(e) {
                document.getElementById('data').innerHTML = e.data;
            });
            """.replace("__STRIPE_FIXTURE__", "sk_live_" + "51ABCDEF1234567890abcdefghijklmnopqrstuvwxyz")
            self.wfile.write(js_body.encode("utf-8"))

        elif self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")

        elif self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi": "3.0.0", "paths": {}}')

        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Silence server log output in test
        pass


class TestPipelineE2E(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def setUpClass(cls):
        import tempfile
        from pathlib import Path
        from app.core.config import settings
        from app.core.database import init_db
        cls._tmp_env = tempfile.TemporaryDirectory(prefix="br_test_e2e_")
        tmp_root = Path(cls._tmp_env.name)
        cls._orig_db = settings.DB_PATH
        cls._orig_archive_db = settings.ARCHIVE_DB_PATH
        cls._orig_out = settings.OUTPUT_DIR
        cls._orig_static = settings.STATIC_DIR
        cls._orig_reports = settings.REPORTS_DIR
        cls._orig_audit = settings.AUDIT_DIR
        cls._orig_cache = os.environ.get("BLACKROUTE_CACHE_DIR")
        cls._orig_env_archive = os.environ.get("BLACKROUTE_ARCHIVE_DB_PATH")
        settings.DB_PATH = tmp_root / "test_blackroute_e2e.db"
        settings.ARCHIVE_DB_PATH = tmp_root / "data" / "test_archive_e2e.db"
        settings.OUTPUT_DIR = tmp_root / "Output"
        settings.STATIC_DIR = tmp_root / "static"
        settings.REPORTS_DIR = tmp_root / "reports"
        settings.AUDIT_DIR = tmp_root / "audit"
        os.environ["BLACKROUTE_CACHE_DIR"] = str(tmp_root / "enclave")
        os.environ["BLACKROUTE_ARCHIVE_DB_PATH"] = str(settings.ARCHIVE_DB_PATH)
        os.makedirs(settings.ARCHIVE_DB_PATH.parent, exist_ok=True)
        os.makedirs(settings.OUTPUT_DIR, exist_ok=True)
        os.makedirs(settings.STATIC_DIR, exist_ok=True)
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        os.makedirs(settings.AUDIT_DIR, exist_ok=True)
        init_db()
        cls.server = HTTPServer(("127.0.0.1", 18888), MockVulnerableHandler)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        from app.core.config import settings
        cls.server.shutdown()
        cls.server.server_close()
        settings.DB_PATH = cls._orig_db
        settings.ARCHIVE_DB_PATH = cls._orig_archive_db
        settings.OUTPUT_DIR = cls._orig_out
        settings.STATIC_DIR = cls._orig_static
        settings.REPORTS_DIR = cls._orig_reports
        settings.AUDIT_DIR = cls._orig_audit
        if cls._orig_cache is None:
            os.environ.pop("BLACKROUTE_CACHE_DIR", None)
        else:
            os.environ["BLACKROUTE_CACHE_DIR"] = cls._orig_cache
        if cls._orig_env_archive is None:
            os.environ.pop("BLACKROUTE_ARCHIVE_DB_PATH", None)
        else:
            os.environ["BLACKROUTE_ARCHIVE_DB_PATH"] = cls._orig_env_archive
        cls._tmp_env.cleanup()

    def _auth_client(self, role: str = "admin"):
        import secrets
        from fastapi.testclient import TestClient
        from blackroute_web import app
        from app.core.auth import SESSION_COOKIE_NAME, create_session, create_user
        uname = f"e2e_{role}_{secrets.token_hex(4)}"
        uid = create_user(uname, "Str0ngE2EPass!23", role=role)
        raw_tok, csrf_tok = create_session(uid, uname, role, source_ip="127.0.0.1")
        client = TestClient(app)
        client.cookies.set(SESSION_COOKIE_NAME, raw_tok)
        return client, csrf_tok

    async def test_full_web_scan_pipeline(self):
        target = "http://127.0.0.1:18888"
        # Test Active Mode (stealth_mode=False) to verify active API exposure probes
        scanner = WebScanner(
            target_url=target,
            shadow_mode=True,
            local_staging=True,
            stealth_mode=False,
            engagement_id="CN-TEST-ENGAGE"
        )

        await scanner.run_pipeline()

        self.assertTrue(len(scanner.findings) > 0, "Pipeline should generate findings")
        self.assertTrue(len(scanner.endpoints) > 0, "Spider should harvest endpoints")

        # Verify finding categories present
        cats = {f["category"] for f in scanner.findings}
        self.assertIn("HEADERS", cats)
        self.assertIn("COOKIES", cats)
        self.assertIn("SECRETS", cats)
        self.assertIn("DOM_XSS", cats)
        self.assertIn("API_EXPOSURE", cats)

        # Verify DB persistence
        scan_rec, db_findings, db_endpoints = get_latest_scan_findings()
        self.assertIsNotNone(scan_rec)
        self.assertEqual(scan_rec["target_url"], f"{target}/")
        self.assertEqual(len(db_findings), len(scanner.findings))
        self.assertTrue(all("curl" in f.get("curl_command", "") for f in db_findings), "Every finding must include a cURL PoC")

        # Verify STIX 2.1 export via authenticated client
        client, _ = self._auth_client("exporter")
        stix_resp = client.get("/api/export/stix")
        self.assertEqual(stix_resp.status_code, 200)
        stix_data = stix_resp.json()
        self.assertEqual(stix_data["type"], "bundle")
        self.assertTrue(len(stix_data["objects"]) > 1)

        # Verify TAXII export
        taxii_resp = client.get("/api/export/taxii")
        self.assertEqual(taxii_resp.status_code, 200)
        taxii_data = taxii_resp.json()
        self.assertIn("objects", taxii_data)

    async def test_stealth_mode_suppression(self):
        """Verify that Stealth Protocol suppresses intrusive Phase 5 active path probes."""
        target = "http://127.0.0.1:18888"
        stealth_scanner = WebScanner(
            target_url=target,
            shadow_mode=True,
            local_staging=True,
            stealth_mode=True
        )

        await stealth_scanner.run_pipeline()

        cats = {f["category"] for f in stealth_scanner.findings}
        # In stealth mode, sensitive route probes (/.git, /actuator, .env) must NOT be executed
        self.assertNotIn("API_EXPOSURE", cats, "Stealth mode must suppress noisy API_EXPOSURE probes")
        # Non-intrusive checks should still pass
        self.assertIn("HEADERS", cats)
        self.assertIn("COOKIES", cats)
        self.assertIn("SECRETS", cats)
        self.assertIn("DOM_XSS", cats)

    async def test_decoupled_scan_and_on_demand_reporting(self):
        """Verify that scan completes without PDF when generate_pdf=False, and report can be compiled on-demand."""
        target = "http://127.0.0.1:18888"
        decoupled_scanner = WebScanner(
            target_url=target,
            shadow_mode=True,
            local_staging=True,
            stealth_mode=True,
            generate_pdf=False
        )

        await decoupled_scanner.run_pipeline()
        self.assertTrue(len(decoupled_scanner.findings) > 0)

        # Confirm scan record exists in database
        scan, findings, _ = get_latest_scan_findings()
        self.assertIsNotNone(scan)
        self.assertEqual(scan["report_file"], "", "Report file should be empty during decoupled scan")

        # Compile report on-demand via authenticated API handler + CSRF and fetch via /api/reports/
        client, csrf = self._auth_client("admin")
        res = client.post(f"/api/scans/{scan['id']}/report", headers={"X-CSRF-Token": csrf})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "success")
        self.assertTrue(data["report_file"].endswith(".pdf"))
        self.assertIn("/api/reports/", data["download_url"])
        dl_resp = client.get(data["download_url"])
        self.assertEqual(dl_resp.status_code, 200)
        self.assertTrue(dl_resp.content.startswith(b"%PDF"))

    async def test_multi_target_batch_pipeline_and_zip_export(self):
        """Verify batch pipeline generates Output/Targ001..Targ00N with .md and .pdf reports and exports ZIP archive."""
        import io
        import zipfile
        from app.core.security import parse_src_list
        from app.core.scanner import run_batch_scan_pipeline
        from app.core.config import settings

        raw_csv = "http://127.0.0.1:18888,http://127.0.0.1:18888/dashboard"
        targets = parse_src_list(raw_csv)
        self.assertEqual(len(targets), 2)

        batch_results = await run_batch_scan_pipeline(
            targets=targets,
            shadow_mode=True,
            local_staging=True,
            stealth_mode=True
        )
        self.assertEqual(len(batch_results), 2)

        # Verify Output/Targ001 and Output/Targ002 directory structure & files
        targ1_dir = settings.OUTPUT_DIR / "Targ001"
        targ2_dir = settings.OUTPUT_DIR / "Targ002"
        self.assertTrue(targ1_dir.is_dir(), "Output/Targ001 must exist")
        self.assertTrue(targ2_dir.is_dir(), "Output/Targ002 must exist")

        for idx, t_dir in enumerate([targ1_dir, targ2_dir], start=1):
            files = [f.name for f in t_dir.iterdir() if f.is_file()]
            md_files = [f for f in files if f.startswith("blackroute_triage_scan_") and f.endswith(".md")]
            pdf_files = [f for f in files if f.startswith("BlackRoute_Web_Report_") and f.endswith(".pdf")]
            self.assertEqual(len(md_files), 1, f"Targ00{idx} must contain 1 triage .md file, got {files}")
            self.assertEqual(len(pdf_files), 1, f"Targ00{idx} must contain 1 VIDS .pdf report, got {files}")

        # Verify ZIP Archive Compilation & Export Endpoint
        client, _ = self._auth_client("exporter")
        zip_resp = client.get("/api/export/batch-zip")
        self.assertEqual(zip_resp.status_code, 200)
        self.assertEqual(zip_resp.headers.get("content-type"), "application/zip")

        with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
            names = zf.namelist()
            self.assertTrue(any(n.startswith("Output/Targ001/blackroute_triage_scan_") and n.endswith(".md") for n in names))
            self.assertTrue(any(n.startswith("Output/Targ001/BlackRoute_Web_Report_") and n.endswith(".pdf") for n in names))
            self.assertTrue(any(n.startswith("Output/Targ002/blackroute_triage_scan_") and n.endswith(".md") for n in names))
            self.assertTrue(any(n.startswith("Output/Targ002/BlackRoute_Web_Report_") and n.endswith(".pdf") for n in names))

if __name__ == "__main__":
    unittest.main()

