import asyncio
import base64
import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.core.audit_log import list_audit_events, record_audit_event, verify_audit_chain
from app.core.auth import (
    LOGIN_CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_session,
    create_user,
    init_auth_store,
    needs_initial_setup,
)
from app.core.config import settings
from app.core.database import get_scan_by_id, init_db, save_scan_record
from app.core.http_client import create_safe_async_client, safe_request
from app.core.scanner import WebScanner
from app.core.security import (
    _get_master_key,
    decrypt_aes256_gcm,
    encrypt_aes256_gcm,
    is_prohibited_ip,
    redact_secrets,
    redact_url_secrets,
    sign_payload_ecdsa_p256,
    verify_host_and_origin,
    verify_payload_ecdsa_p256,
)
from blackroute_web import app

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSecurityRemediationSuite(unittest.TestCase):
    """Comprehensive verification suite covering Findings 1–22."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="br_sec_remed_")
        self.tmp_root = Path(self.tmp_dir.name)
        self.orig_db = settings.DB_PATH
        self.orig_archive_db = settings.ARCHIVE_DB_PATH
        self.orig_reports = settings.REPORTS_DIR
        self.orig_audit = settings.AUDIT_DIR
        self.orig_output = settings.OUTPUT_DIR
        self.orig_cache = os.environ.get("BLACKROUTE_CACHE_DIR")
        self.orig_env_archive = os.environ.get("BLACKROUTE_ARCHIVE_DB_PATH")
        self.orig_trust_proxy = os.environ.get("BLACKROUTE_TRUST_PROXY_AUTH")
        self.orig_proxy_secret = os.environ.get("BLACKROUTE_PROXY_SHARED_SECRET")

        settings.DB_PATH = self.tmp_root / "sec_test.db"
        settings.ARCHIVE_DB_PATH = self.tmp_root / "data" / "sec_archive.db"
        settings.REPORTS_DIR = self.tmp_root / "reports"
        settings.AUDIT_DIR = self.tmp_root / "audit"
        settings.OUTPUT_DIR = self.tmp_root / "Output"
        os.environ["BLACKROUTE_CACHE_DIR"] = str(self.tmp_root / "enclave")
        os.environ["BLACKROUTE_ARCHIVE_DB_PATH"] = str(settings.ARCHIVE_DB_PATH)
        os.environ.pop("BLACKROUTE_TRUST_PROXY_AUTH", None)
        os.environ.pop("BLACKROUTE_PROXY_SHARED_SECRET", None)

        init_db()

    def tearDown(self):
        settings.DB_PATH = self.orig_db
        settings.ARCHIVE_DB_PATH = self.orig_archive_db
        settings.REPORTS_DIR = self.orig_reports
        settings.AUDIT_DIR = self.orig_audit
        settings.OUTPUT_DIR = self.orig_output
        if self.orig_cache is None:
            os.environ.pop("BLACKROUTE_CACHE_DIR", None)
        else:
            os.environ["BLACKROUTE_CACHE_DIR"] = self.orig_cache
        if self.orig_env_archive is None:
            os.environ.pop("BLACKROUTE_ARCHIVE_DB_PATH", None)
        else:
            os.environ["BLACKROUTE_ARCHIVE_DB_PATH"] = self.orig_env_archive
        if self.orig_trust_proxy is None:
            os.environ.pop("BLACKROUTE_TRUST_PROXY_AUTH", None)
        else:
            os.environ["BLACKROUTE_TRUST_PROXY_AUTH"] = self.orig_trust_proxy
        if self.orig_proxy_secret is None:
            os.environ.pop("BLACKROUTE_PROXY_SHARED_SECRET", None)
        else:
            os.environ["BLACKROUTE_PROXY_SHARED_SECRET"] = self.orig_proxy_secret
        self.tmp_dir.cleanup()

    def _client_for_role(self, role: str) -> tuple[TestClient, str]:
        uname = f"user_{role}_{os.urandom(3).hex()}"
        uid = create_user(uname, "Str0ngSecPass!99", role=role)
        tok, csrf = create_session(uid, uname, role, source_ip="127.0.0.1")
        client = TestClient(app)
        client.cookies.set(SESSION_COOKIE_NAME, tok)
        return client, csrf

    # ------------------------------------------------------------------
    # Findings 1, 6, 9: Auth, RBAC, CSRF, Reports Isolation
    # ------------------------------------------------------------------
    def test_f1_f9_authentication_and_rbac_matrix(self):
        anon = TestClient(app, follow_redirects=False)
        self.assertEqual(anon.get("/api/health").status_code, 200)

        for ep in (
            "/api/status",
            "/api/engines-status",
            "/api/compliance/cmmc",
            "/api/export/stix",
            "/api/export/sarif",
            "/api/export/batch-zip",
            "/api/audit-events",
            "/api/v1/archive/export/stream",
            "/api/v1/archive/export/sqlite-snapshot",
        ):
            self.assertEqual(anon.get(ep).status_code, 401, f"Expected 401 for anonymous GET {ep}")

        # HTMX fragment endpoints return 401 for HX-Request and 303 redirect for plain browser GET
        self.assertEqual(
            anon.get("/ui/triage-queue/evidence/NOPE", headers={"HX-Request": "true"}).status_code,
            401,
        )
        r_ui = anon.get("/ui/triage-queue/evidence/NOPE")
        self.assertEqual(r_ui.status_code, 303)
        self.assertEqual(r_ui.headers.get("location"), "/login")

        # Browser GET redirects to /login
        r_home = anon.get("/", headers={"Accept": "text/html"})
        self.assertEqual(r_home.status_code, 303)
        self.assertEqual(r_home.headers.get("location"), "/login")

        viewer, v_csrf = self._client_for_role("viewer")
        self.assertEqual(viewer.get("/").status_code, 200)
        self.assertEqual(viewer.get("/api/status").status_code, 200)
        self.assertEqual(viewer.get("/api/compliance/cmmc").status_code, 200)
        self.assertEqual(viewer.post("/api/scan", data={"target_url": "https://example.com"}, headers={"X-CSRF-Token": v_csrf}).status_code, 403)
        self.assertEqual(viewer.get("/api/export/stix").status_code, 403)
        self.assertEqual(viewer.get("/ui/triage-queue/evidence/NOPE").status_code, 403)
        self.assertEqual(viewer.get("/api/audit-events").status_code, 403)

        operator, o_csrf = self._client_for_role("operator")
        self.assertEqual(operator.get("/ui/triage-queue/evidence/NOPE").status_code, 200)
        self.assertEqual(operator.get("/api/export/stix").status_code, 403)
        self.assertEqual(operator.get("/api/audit-events").status_code, 403)
        self.assertEqual(
            operator.post("/api/scan", data={"target_url": "http://["}, headers={"X-CSRF-Token": o_csrf}).status_code,
            200,
        )

        exporter, _ = self._client_for_role("exporter")
        self.assertEqual(exporter.get("/api/export/stix").status_code, 200)
        self.assertEqual(exporter.get("/api/audit-events").status_code, 403)

        admin, _ = self._client_for_role("admin")
        self.assertEqual(admin.get("/api/audit-events").status_code, 200)
        self.assertEqual(admin.get("/api/audit-events/verify").status_code, 200)

    def test_f1_login_flow_and_trusted_proxy_fail_closed(self):
        client = TestClient(app, follow_redirects=False)
        r_get = client.get("/login")
        self.assertEqual(r_get.status_code, 200)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get.text)
        self.assertIsNotNone(m)
        login_csrf = m.group(1)

        create_user("alice", "AliceSuperSecret!123", role="operator")
        # Bad password -> 401
        bad = client.post("/login", data={"username": "alice", "password": "wrong", "csrf_token": login_csrf})
        self.assertEqual(bad.status_code, 401)

        # Refresh login csrf & sign in cleanly
        r_get2 = client.get("/login")
        login_csrf2 = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_get2.text).group(1)
        ok = client.post("/login", data={"username": "alice", "password": "AliceSuperSecret!123", "csrf_token": login_csrf2})
        self.assertEqual(ok.status_code, 303)
        self.assertIn(SESSION_COOKIE_NAME, ok.cookies)

        me = client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["username"], "alice")
        self.assertEqual(me.json()["role"], "operator")

        # Spoofed proxy headers must fail when BLACKROUTE_TRUST_PROXY_AUTH is disabled
        spoof = TestClient(app)
        self.assertEqual(
            spoof.get(
                "/api/status",
                headers={"X-Forwarded-User": "admin", "X-Forwarded-Role": "admin", "X-BlackRoute-Proxy-Secret": "anything"},
            ).status_code,
            401,
        )

    def test_f6_csrf_enforcement_on_all_mutations(self):
        admin, csrf = self._client_for_role("admin")
        # Missing CSRF token -> 403
        self.assertEqual(admin.post("/api/scan", data={"target_url": "https://example.com"}).status_code, 403)
        self.assertEqual(admin.post("/api/v1/archive/label/NONEXISTENT?val=1").status_code, 403)
        self.assertEqual(
            admin.post(
                "/api/v1/archive/import/teacher-grades",
                files={"file": ("t.jsonl", b"", "application/x-ndjson")},
            ).status_code,
            403,
        )
        self.assertEqual(admin.post("/logout").status_code, 403)

        # Wrong CSRF token -> 403
        self.assertEqual(
            admin.post("/api/scan", data={"target_url": "https://example.com"}, headers={"X-CSRF-Token": "wrong"}).status_code,
            403,
        )

        # Valid CSRF token -> succeeds
        self.assertEqual(
            admin.post("/logout", headers={"X-CSRF-Token": csrf}, follow_redirects=False).status_code,
            303,
        )

    def test_f9_reports_not_in_static_and_gated_by_auth(self):
        scan_id = save_scan_record(
            target_url="https://example.com/",
            findings=[{"severity": "HIGH", "category": "HEADERS", "title": "Test", "endpoint": "https://example.com/", "evidence": "SECRET_EVIDENCE_XYZ"}],
        )
        admin, csrf = self._client_for_role("admin")
        resp = admin.post(f"/api/scans/{scan_id}/report", headers={"X-CSRF-Token": csrf})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["download_url"].startswith("/api/reports/"))
        self.assertFalse((settings.STATIC_DIR / data["report_file"]).exists())
        self.assertTrue((settings.REPORTS_DIR / data["report_file"]).is_file())

        anon = TestClient(app)
        self.assertEqual(anon.get(data["download_url"]).status_code, 401)
        self.assertEqual(anon.get(f"/static/{data['report_file']}").status_code, 404)

    # ------------------------------------------------------------------
    # Findings 2 & 19: Honest Compliance Posture & Unvalidated Engine Flags
    # ------------------------------------------------------------------
    def test_f2_f19_honest_compliance_and_rust_fips_status(self):
        viewer, _ = self._client_for_role("viewer")
        resp = viewer.get("/api/compliance/cmmc")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIsNone(body["sprs_score"])
        self.assertEqual(body["assessment_status"], "UNASSESSED_RUNTIME_CONFIGURATION_REPORT")
        self.assertFalse(body["compliance_claims"]["cui_handling_authorized"])
        self.assertEqual(body["compliance_claims"]["fips_140_3"], "NOT_VALIDATED")
        self.assertEqual(body["compliance_claims"]["cmmc_level_2"], "NOT_ASSESSED")
        self.assertEqual(body["compliance_claims"]["fedramp"], "NOT_AUTHORIZED")
        for c in body["controls"]:
            self.assertNotEqual(c.get("status"), "PASS")
            self.assertTrue(c.get("independent_assessment_required"))

        spider_bin = REPO_ROOT / "bin" / "web_spider"
        if spider_bin.is_file():
            out = subprocess.check_output(
                [str(spider_bin), str(REPO_ROOT / "app" / "templates"), "1"],
                text=True,
                timeout=10,
            )
            parsed = json.loads(out)
            self.assertFalse(parsed["fips_140_3_validated"])
            self.assertEqual(parsed["crypto_module_status"], "UNVALIDATED_STANDARD_RUST")

    # ------------------------------------------------------------------
    # Findings 3 & 10: Fail-Closed Crypto, ECDSA-P256, Symlink Rejection, 0600 DB
    # ------------------------------------------------------------------
    def test_f3_f10_real_crypto_negative_checks_and_at_rest_encryption(self):
        ct = encrypt_aes256_gcm(b"sensitive_payload")
        self.assertEqual(decrypt_aes256_gcm(ct), b"sensitive_payload")

        # Legacy custom AESGCM0 fallback must be rejected
        fake_legacy = base64.b64encode(b"AESGCM0:" + b"\x00" * 40).decode("ascii")
        with self.assertRaises(ValueError):
            decrypt_aes256_gcm(fake_legacy)

        # Wrong AAD / tampering must fail
        with self.assertRaises(Exception):
            decrypt_aes256_gcm(ct, aad=b"WRONG-AAD")

        sig = sign_payload_ecdsa_p256(b"integrity-message")
        self.assertEqual(sig["algorithm"], "ECDSA-P256-SHA256")
        self.assertTrue(verify_payload_ecdsa_p256(b"integrity-message", sig["signature_hex"], sig["public_key_pem"]))
        self.assertFalse(verify_payload_ecdsa_p256(b"modified-message", sig["signature_hex"], sig["public_key_pem"]))

        # Symlink master.key must be rejected
        sym_dir = self.tmp_root / "sym_enclave"
        sym_dir.mkdir(mode=0o700)
        os.symlink("/etc/passwd", sym_dir / "master.key")
        with mock.patch.dict(os.environ, {"BLACKROUTE_CACHE_DIR": str(sym_dir)}):
            with self.assertRaises(ValueError):
                _get_master_key()

        # DB / WAL / SHM permissions 0o600 and findings encrypted at rest
        scan_id = save_scan_record(
            target_url="https://target.example.com/?token=secret123",
            findings=[
                {
                    "severity": "HIGH",
                    "category": "SECRETS",
                    "title": "Token Leak",
                    "endpoint": "https://target.example.com/api?api_key=abc999",
                    "evidence": "RAW_EVIDENCE_SHOULD_BE_ENCRYPTED",
                    "curl_command": "curl https://target.example.com",
                }
            ],
        )
        self.assertEqual(os.stat(settings.DB_PATH).st_mode & 0o777, 0o600)
        conn = sqlite3.connect(str(settings.DB_PATH))
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT evidence, curl_command FROM findings WHERE scan_id = ?", (scan_id,)).fetchone()
        conn.close()
        self.assertTrue(row["evidence"].startswith("ENC:AES256GCM:"))
        self.assertNotIn("RAW_EVIDENCE_SHOULD_BE_ENCRYPTED", row["evidence"])

        scan, findings, _ = get_scan_by_id(scan_id)
        self.assertEqual(findings[0]["evidence"], "RAW_EVIDENCE_SHOULD_BE_ENCRYPTED")
        self.assertNotIn("secret123", scan["target_url"])

    # ------------------------------------------------------------------
    # Finding 4: Outbound TLS Mandatory Verification
    # ------------------------------------------------------------------
    def test_f4_outbound_tls_rejects_self_signed_cert_and_no_verify_false(self):
        # Verify zero verify=False in production Python modules
        for sub in ("app", "routes", "services"):
            for pyf in (REPO_ROOT / sub).rglob("*.py"):
                txt = pyf.read_text(encoding="utf-8")
                self.assertNotIn("verify=False", txt, f"Found verify=False in {pyf}")

        # Generate ephemeral self-signed cert in temp dir
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(priv, hashes.SHA256())
        )
        cert_file = self.tmp_root / "selfsigned.crt"
        key_file = self.tmp_root / "selfsigned.key"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
        )

        class OKHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"tls-ok")
            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), OKHandler)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            async def probe_untrusted():
                async with create_safe_async_client(allow_local_staging=True) as c:
                    await safe_request(c, "GET", f"https://127.0.0.1:{port}/", allow_local_staging=True)

            with self.assertRaises(httpx_or_ssl_error()):
                asyncio.run(probe_untrusted())
        finally:
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------
    # Finding 7: Host & Origin Authority Parsing
    # ------------------------------------------------------------------
    def test_f7_host_and_origin_strict_parsing(self):
        self.assertTrue(verify_host_and_origin("[::1]:8090", "http://[::1]:8090", None))
        self.assertTrue(verify_host_and_origin("127.0.0.1:8000", "http://127.0.0.1:8000", "http://127.0.0.1:8000/ui/archive"))
        self.assertFalse(verify_host_and_origin("127.0.0.1:8000", "http://localhost.attacker.example", None))
        self.assertFalse(verify_host_and_origin("127.0.0.1:8000", "http://user@localhost:8000", None))
        self.assertFalse(verify_host_and_origin("127.0.0.1:8000", "null", None))
        self.assertFalse(verify_host_and_origin("127.0.0.1:8090", "null", "", "cross-site"))
        self.assertFalse(verify_host_and_origin("127.0.0.1:8090", "http://127.0.0.1:8090", "", "cross-site"))
        self.assertTrue(verify_host_and_origin("127.0.0.1:8090", "null", "", "same-origin"))
        self.assertFalse(verify_host_and_origin("user@127.0.0.1:8000", None, None))
        self.assertFalse(verify_host_and_origin("[::1]:notaport", None, None))

    # ------------------------------------------------------------------
    # Finding 8: SSRF Redirect & IP-Pinning Protection
    # ------------------------------------------------------------------
    def test_f8_ssrf_redirects_and_ipv4_mapped_ipv6_blocked(self):
        self.assertIsNotNone(is_prohibited_ip("::ffff:169.254.169.254", allow_local_staging=True))
        self.assertIsNotNone(is_prohibited_ip("::ffff:127.0.0.1", allow_local_staging=False))
        self.assertIsNotNone(is_prohibited_ip("fd00:ec2::254", allow_local_staging=True))

        class RedirHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), RedirHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            async def run_redir():
                async with create_safe_async_client(allow_local_staging=True) as c:
                    await safe_request(c, "GET", f"http://127.0.0.1:{port}/", allow_local_staging=True)
            with self.assertRaises(ValueError):
                asyncio.run(run_redir())
        finally:
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------
    # Findings 11, 12, 13: Strict CSP, JSON SSE, No Inline Scripts/Styles, Redaction
    # ------------------------------------------------------------------
    def test_f11_f12_f13_strict_csp_templates_json_sse_and_redaction(self):
        admin, _ = self._client_for_role("admin")
        resp = admin.get("/")
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

        # Verify templates have zero inline <script>, onclick=, style=, or insertAdjacentHTML
        for tpl in (REPO_ROOT / "app" / "templates").rglob("*.html"):
            content = tpl.read_text(encoding="utf-8")
            self.assertNotRegex(content, r"<script(?![^>]*\bsrc=)", f"Inline <script> in {tpl}")
            self.assertNotIn("onclick=", content.lower(), f"Inline onclick in {tpl}")
            self.assertNotIn("style=", content.lower(), f"Inline style in {tpl}")
            self.assertNotIn("insertAdjacentHTML", content, f"insertAdjacentHTML in {tpl}")

        # dashboard.js must not use insertAdjacentHTML or innerHTML
        dash_js = (REPO_ROOT / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
        self.assertNotIn("insertAdjacentHTML", dash_js)
        self.assertNotIn("innerHTML", dash_js)

        # Secret redaction in logs & URLs
        scanner = WebScanner(target_url="https://example.com/?token=supersecret123")
        scanner.log("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig789 failed on https://u:pass123@example.com/login?api_key=xyz999", "error")
        from app.core.scanner import SCAN_LOGS
        latest = json.loads(SCAN_LOGS[-1])
        self.assertEqual(latest["type"], "log")
        self.assertNotIn("supersecret123", latest["message"])
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", latest["message"])
        self.assertNotIn("pass123", latest["message"])
        self.assertNotIn("xyz999", latest["message"])
        self.assertIn("[REDACTED", redact_secrets("Cookie: session=abc123"))
        self.assertNotIn("mysecret", redact_url_secrets("https://example.com/cb?access_token=mysecret"))

    # ------------------------------------------------------------------
    # Findings 5, 14, 15, 16, 17, 18: Container, Locking, CI, SBOM
    # ------------------------------------------------------------------
    def test_f5_f14_f15_f16_f17_f18_supply_chain_and_container_layout(self):
        df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        for req_copy in ("COPY routes ", "COPY services ", "COPY db ", "COPY app ", "COPY Sources ", "COPY scripts ", "COPY zstandard.py", "COPY blackroute_web.py"):
            self.assertIn(req_copy, df)
        self.assertIn("--require-hashes", df)
        self.assertIn("--locked", df)
        self.assertNotIn("sh.rustup.rs", df)
        self.assertIn("/api/health", df)

        dc = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", dc)
        self.assertIn("127.0.0.1:8000:8000", dc)
        self.assertIn("./app/static:/app/app/static:ro", dc)
        self.assertIn("tls-proxy:", dc)

        lock_txt = (REPO_ROOT / "requirements.lock").read_text(encoding="utf-8")
        self.assertIn("--hash=sha256:", lock_txt)
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "security-ci.yml").is_file())

        # Verify SBOM check script passes
        from scripts.generate_sbom import verify_sboms
        self.assertEqual(verify_sboms(REPO_ROOT), [])

        # Isolated container-layout startup smoke test (mirroring Dockerfile COPY items)
        stage_dir = self.tmp_root / "container_app"
        stage_dir.mkdir()
        for d in ("app", "routes", "services", "db", "Sources", "scripts"):
            shutil.copytree(REPO_ROOT / d, stage_dir / d, ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("blackroute_web.py", "zstandard.py", "CyberNestLabsLogo.png", "SBOM.cyclonedx.json", "SBOM.spdx.json"):
            shutil.copy2(REPO_ROOT / f, stage_dir / f)

        smoke_code = (
            "import os, sys; "
            "import blackroute_web; "
            "from fastapi.testclient import TestClient; "
            "blackroute_web.init_db(); "
            "c = TestClient(blackroute_web.app); "
            "assert c.get('/api/health').status_code == 200; "
            "assert c.get('/api/status').status_code == 401; "
            "print('isolated-layout-ok')"
        )
        env = os.environ.copy()
        env["BLACKROUTE_DB_PATH"] = str(self.tmp_root / "c_web.db")
        env["BLACKROUTE_ARCHIVE_DB_PATH"] = str(self.tmp_root / "c_arch.db")
        env["BLACKROUTE_DATA_DIR"] = str(self.tmp_root / "c_data")
        env["BLACKROUTE_REPORTS_DIR"] = str(self.tmp_root / "c_data" / "reports")
        env["BLACKROUTE_AUDIT_DIR"] = str(self.tmp_root / "c_data" / "audit")
        env["BLACKROUTE_CACHE_DIR"] = str(self.tmp_root / "c_enclave")
        proc = subprocess.run(
            [os.sys.executable, "-c", smoke_code],
            cwd=str(stage_dir),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("isolated-layout-ok", proc.stdout)

    # ------------------------------------------------------------------
    # Findings 20 & 22: Audit Chain Tamper Detection & Safe Backup
    # ------------------------------------------------------------------
    def test_f20_f22_audit_chain_tamper_detection_and_safe_backup(self):
        record_audit_event("op1", "operator", "SCAN_STARTED", "https://example.com", "127.0.0.1", "ALLOW", {"k": "v"})
        record_audit_event("op1", "operator", "EXPORT_DOWNLOADED", "/api/export/sarif", "127.0.0.1", "ALLOW")
        events = list_audit_events(limit=10)
        self.assertGreaterEqual(len(events), 2)
        self.assertEqual(verify_audit_chain()["valid"], True)

        # Tamper with an audit row in SQLite and verify chain detection catches it
        conn = sqlite3.connect(str(settings.DB_PATH))
        conn.execute("UPDATE audit_events SET outcome = 'FORGED' WHERE seq = 1")
        conn.commit()
        conn.close()
        tamper_res = verify_audit_chain()
        self.assertFalse(tamper_res["valid"])
        self.assertTrue(len(tamper_res["errors"]) >= 1)

        # Apostrophe path backup + signed manifest
        bdir = self.tmp_root / "o'brien_backups"
        proc = subprocess.run(
            ["/bin/sh", str(REPO_ROOT / "scripts" / "backup_and_sign.sh"), str(settings.ARCHIVE_DB_PATH), str(bdir)],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("SIGNED:", proc.stdout)
        manifests = list(bdir.glob("*.manifest.json"))
        self.assertEqual(len(manifests), 1)
        mdata = json.loads(manifests[0].read_text(encoding="utf-8"))
        snap_file = bdir / mdata["snapshot_file"]
        self.assertEqual(os.stat(snap_file).st_mode & 0o777, 0o600)
        core = {
            "snapshot_file": mdata["snapshot_file"],
            "source_db_name": mdata["source_db_name"],
            "timestamp_utc": mdata["timestamp_utc"],
            "size_bytes": mdata["size_bytes"],
            "sha256": mdata["sha256"],
        }
        self.assertTrue(
            verify_payload_ecdsa_p256(
                json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                mdata["signature"]["signature_hex"],
                mdata["signature"]["public_key_pem"],
            )
        )

        # Symlink backup dir rejected
        sym_bdir = self.tmp_root / "symlink_bdir"
        os.symlink(str(self.tmp_root), sym_bdir)
        fail_proc = subprocess.run(
            ["/bin/sh", str(REPO_ROOT / "scripts" / "backup_and_sign.sh"), str(settings.ARCHIVE_DB_PATH), str(sym_bdir)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(fail_proc.returncode, 0)

        # When backup execution fails inside commit_operator_verdict, NEVER fake an audit-lock SHA256
        admin, csrf = self._client_for_role("admin")
        with mock.patch("routes.archive_api.subprocess.run", side_effect=OSError("backup binary unavailable")):
            lbl_resp = admin.post(
                "/api/v1/archive/label/TEST-ID?val=1",
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(lbl_resp.status_code, 200)
            self.assertIn("BACKUP_FAILED", lbl_resp.text)
            self.assertNotIn("SHA256:", lbl_resp.text)

    # ------------------------------------------------------------------
    # Finding 21: Security Governance Artifacts
    # ------------------------------------------------------------------
    def test_f21_governance_documents_present(self):
        for rel in (
            "SECURITY.md",
            "docs/security/THREAT_MODEL.md",
            "docs/security/CUI_DATA_FLOW_AND_BOUNDARY.md",
            "docs/security/ADR_SECURITY_DECISIONS.md",
            "docs/security/SSP_CONTROL_MAPPING.md",
            "docs/security/OPERATIONAL_RUNBOOKS.md",
        ):
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing governance artifact: {rel}")
            self.assertGreater(p.stat().st_size, 200)

    def test_first_run_setup_encrypted_credentials_and_account_console(self):
        # 1. Verify fresh store requires initial setup and shreds legacy bootstrap_admin.txt
        enclave_dir = self.tmp_root / "enclave"
        enclave_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        legacy_boot = enclave_dir / "bootstrap_admin.txt"
        legacy_boot.write_text("username=admin\npassword=plaintext\n", encoding="utf-8")
        init_auth_store()
        self.assertFalse(legacy_boot.exists())
        self.assertTrue(needs_initial_setup())

        # Verify auth.js obeys strict DOM safety
        auth_js = (REPO_ROOT / "app" / "static" / "js" / "auth.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", auth_js)
        self.assertNotIn("insertAdjacentHTML", auth_js)

        client = TestClient(app, follow_redirects=False)
        r_login = client.get("/login")
        self.assertEqual(r_login.status_code, 200)
        self.assertEqual(r_login.headers.get("Referrer-Policy"), "same-origin")
        self.assertIn("Create Primary Administrator Account", r_login.text)
        r_setup = client.get("/setup")
        self.assertEqual(r_setup.status_code, 200)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_setup.text)
        self.assertIsNotNone(m)
        setup_csrf = m.group(1)

        # 2. Reject weak password and confirmation mismatch
        weak_resp = client.post(
            "/setup",
            data={
                "username": "secadmin",
                "password": "short",
                "confirm_password": "short",
                "csrf_token": setup_csrf,
            },
        )
        self.assertEqual(weak_resp.status_code, 400)
        self.assertTrue(needs_initial_setup())

        setup_csrf2 = re.search(r'name="csrf_token"\s+value="([^"]+)"', weak_resp.text).group(1)
        mismatch_resp = client.post(
            "/setup",
            data={
                "username": "secadmin",
                "password": "Ent3rprise!Audit99",
                "confirm_password": "Ent3rprise!Different99",
                "csrf_token": setup_csrf2,
            },
        )
        self.assertEqual(mismatch_resp.status_code, 400)

        # 3. Verify cross-site Origin: null is blocked (CWE-346), while Firefox same-origin Origin: null succeeds
        setup_csrf3 = re.search(r'name="csrf_token"\s+value="([^"]+)"', mismatch_resp.text).group(1)
        cross_site_blocked = client.post(
            "/setup",
            headers={"Origin": "null", "Sec-Fetch-Site": "cross-site", "Host": "127.0.0.1:8090"},
            data={
                "username": "secadmin",
                "password": "Ent3rprise!Audit99",
                "confirm_password": "Ent3rprise!Audit99",
                "csrf_token": setup_csrf3,
            },
        )
        self.assertEqual(cross_site_blocked.status_code, 403)
        self.assertIn("CWE-346 Access Denied", cross_site_blocked.text)

        ok_resp = client.post(
            "/setup",
            headers={"Origin": "null", "Sec-Fetch-Site": "same-origin", "Host": "127.0.0.1:8090"},
            data={
                "username": "secadmin",
                "display_name": "Lead Auditor",
                "organization": "CyberNest Audit Unit",
                "password": "Ent3rprise!Audit99",
                "confirm_password": "Ent3rprise!Audit99",
                "csrf_token": setup_csrf3,
            },
        )
        self.assertEqual(ok_resp.status_code, 303)
        self.assertEqual(ok_resp.headers.get("location"), "/?onboarding=complete")
        self.assertIn(SESSION_COOKIE_NAME, ok_resp.cookies)
        self.assertFalse(needs_initial_setup())
        self.assertFalse(legacy_boot.exists())

        # 4. Verify encrypted storage at rest (no plaintext profile or raw pbkdf2 prefix in SQLite)
        conn = sqlite3.connect(str(settings.DB_PATH))
        conn.row_factory = sqlite3.Row
        urow = conn.execute("SELECT password_hash, encrypted_profile FROM users WHERE username = 'secadmin'").fetchone()
        srow = conn.execute("SELECT csrf_token FROM sessions LIMIT 1").fetchone()
        conn.close()
        self.assertTrue(urow["password_hash"].startswith("ENC:AES256GCM:"))
        self.assertNotIn("pbkdf2_sha256$", urow["password_hash"])
        self.assertTrue(urow["encrypted_profile"].startswith("ENC:AES256GCM:"))
        self.assertNotIn("Lead Auditor", urow["encrypted_profile"])
        self.assertTrue(srow["csrf_token"].startswith("ENC:AES256GCM:"))

        # 5. Setup endpoint locks permanently after initialization
        self.assertEqual(client.get("/setup").status_code, 303)
        r_login2 = client.get("/login")
        csrf_after = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_login2.text).group(1)
        replay_setup = client.post(
            "/setup",
            data={
                "username": "rogueadmin",
                "password": "Ent3rprise!Audit99",
                "confirm_password": "Ent3rprise!Audit99",
                "csrf_token": csrf_after,
            },
        )
        self.assertEqual(replay_setup.status_code, 403)

        # 6. Username-bound AAD prevents copying secadmin's verifier onto another user row
        create_user("cloned", "OtherStrong!Pass99", role="viewer")
        conn = sqlite3.connect(str(settings.DB_PATH))
        conn.execute("UPDATE users SET password_hash = ? WHERE username = 'cloned'", (urow["password_hash"],))
        conn.commit()
        conn.close()
        anon = TestClient(app, follow_redirects=False)
        login_page = anon.get("/login")
        lcsrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page.text).group(1)
        swap_attempt = anon.post(
            "/login",
            data={"username": "cloned", "password": "Ent3rprise!Audit99", "csrf_token": lcsrf},
        )
        self.assertEqual(swap_attempt.status_code, 401)

        # 7. Account console, password rotation (revoking prior sessions), and RBAC enforcement
        r_acct = client.get("/ui/account")
        self.assertEqual(r_acct.status_code, 200)
        acct_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_acct.text).group(1)

        # Create an operator from /account/users
        r_new = client.post(
            "/account/users",
            data={
                "username": "op_audit",
                "role": "operator",
                "display_name": "Ops Analyst",
                "organization": "SOC",
                "password": "OpAnalysT!Pass2026",
                "confirm_password": "OpAnalysT!Pass2026",
                "csrf_token": acct_csrf,
            },
        )
        self.assertEqual(r_new.status_code, 200)
        self.assertIn("op_audit", r_new.text)

        # Operator cannot provision users (403)
        op_client, op_csrf = self._client_for_role("operator")
        self.assertEqual(
            op_client.post(
                "/account/users",
                data={
                    "username": "unauth_user",
                    "role": "viewer",
                    "password": "UnauthUser!Pass99",
                    "confirm_password": "UnauthUser!Pass99",
                    "csrf_token": op_csrf,
                },
            ).status_code,
            403,
        )

        # Rotate secadmin password and verify second concurrent session is revoked
        other_sess_tok, _ = create_session(1, "secadmin", "admin", source_ip="127.0.0.1")
        other_client = TestClient(app)
        other_client.cookies.set(SESSION_COOKIE_NAME, other_sess_tok)
        self.assertEqual(other_client.get("/api/auth/me").status_code, 200)

        rot = client.post(
            "/account/password",
            data={
                "current_password": "Ent3rprise!Audit99",
                "new_password": "Rotated!EntPass2026",
                "confirm_password": "Rotated!EntPass2026",
                "csrf_token": acct_csrf,
            },
        )
        self.assertEqual(rot.status_code, 200)
        self.assertEqual(client.get("/api/auth/me").status_code, 200)
        self.assertEqual(other_client.get("/api/auth/me").status_code, 401)
        self.assertTrue(verify_audit_chain()["valid"])

        # 8. Headless BLACKROUTE_ADMIN_PASSWORD bootstrap creates zero plaintext files
        headless_db = self.tmp_root / "headless_auth.db"
        headless_cache = self.tmp_root / "headless_enclave"
        with mock.patch.dict(
            os.environ,
            {
                "BLACKROUTE_ADMIN_USER": "ci_admin",
                "BLACKROUTE_ADMIN_PASSWORD": "Headless!Admin2026",
                "BLACKROUTE_CACHE_DIR": str(headless_cache),
            },
        ):
            init_auth_store(headless_db)
            self.assertFalse(needs_initial_setup(headless_db))
            self.assertFalse((headless_cache / "bootstrap_admin.txt").exists())


def httpx_or_ssl_error():
    import httpx
    return (httpx.ConnectError, ssl.SSLError, OSError)


if __name__ == "__main__":
    unittest.main()
