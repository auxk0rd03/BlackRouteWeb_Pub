import asyncio
import datetime
import html
import io
import json
import threading
import uuid
import os
import re
import zipfile
from typing import Optional, Dict, Any, List
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse

from app.core.audit_log import list_audit_events, record_audit_event, verify_audit_chain
from app.core.auth import AuthPrincipal, get_client_ip, require_permission, verify_csrf
from app.core.database import get_latest_scan_findings, get_scan_by_id, update_scan_report_file
from app.core.config import settings
from app.core.engine_bridge import engine_available
from app.core.security import (
    get_security_posture_report,
    parse_src_list,
    redact_secrets,
    redact_url_secrets,
    resolve_sandboxed_path,
    sanitize_filename,
    sanitize_target_input,
    sense_network_medium_802,
)
from app.core.scanner import (
    WebScanner,
    SCAN_LOGS,
    LOG_SUBSCRIBERS,
    LOGS_LOCK,
    run_batch_scan_pipeline,
    build_markdown_triage,
    generate_target_output_artifacts
)
from Sources.Utilities.vids_pdf_gen import generate_web_report, is_vendor_observation, extract_vendor_name, extract_target_asset

router = APIRouter()
logs_lock = LOGS_LOCK


def _render_input_mode_panel(mode: str = "single", csrf_token: str = "") -> str:
    """Render the HTMX-swappable input mode control panel without inline styles or JS handlers."""
    is_batch = str(mode).lower().strip() == "batch"
    form_endpoint = "/api/scan/batch" if is_batch else "/api/scan"
    mode_val = "batch" if is_batch else "single"
    single_cls = "panel-hidden" if is_batch else "panel-visible"
    batch_cls = "panel-visible" if is_batch else "panel-hidden"
    single_required = "" if is_batch else "required"
    safe_csrf = html.escape(csrf_token or "", quote=True)

    return f"""
    <div class="input-mode-selector">
        <button type="button"
                id="toggle-single-mode"
                data-mode="single"
                class="btn mode-toggle-btn {'active' if not is_batch else ''}"
                hx-get="/api/input-mode?mode=single"
                hx-target="#scan-mode-panel"
                hx-swap="innerHTML">
            Single Target Domain
        </button>
        <button type="button"
                id="toggle-batch-mode"
                data-mode="batch"
                class="btn mode-toggle-btn {'active' if is_batch else ''}"
                hx-get="/api/input-mode?mode=batch"
                hx-target="#scan-mode-panel"
                hx-swap="innerHTML">
            Batch Domain Import
        </button>
    </div>

    <form id="scan-control-form" hx-post="{form_endpoint}" hx-target="#logs-area" hx-swap="innerHTML" hx-encoding="multipart/form-data" enctype="multipart/form-data">
        <input type="hidden" id="input_mode" name="input_mode" value="{mode_val}">
        <input type="hidden" name="csrf_token" value="{safe_csrf}">

        <div id="single-target-controls" class="{single_cls}">
            <label for="target_url" class="field-label">
                Target URL or Domain
            </label>
            <div class="input-group">
                <input type="text" id="target_url" name="target_url" placeholder="https://app.example.com or http://localhost:3000" autocomplete="off" {single_required}>
                <button type="submit" class="btn-scan btn">Start Scan</button>
            </div>
        </div>

        <div id="batch-target-controls" class="{batch_cls}">
            <label for="src_list_file" class="field-label">
                CSV File Upload (src_list.csv)
            </label>
            <div class="input-group mb-10">
                <input type="file" id="src_list_file" name="src_list_file" accept=".csv,text/csv" class="file-input-dark">
            </div>
            <label for="batch_targets" class="field-label">
                Comma-Separated Target Domains
            </label>
            <textarea id="batch_targets" name="batch_targets" rows="3" placeholder="www.website01.com,www.website02.com" class="batch-textarea"></textarea>
            <div class="batch-btn-row">
                <button type="submit" class="btn-scan btn flex-1">Start Batch Scan</button>
                <a href="/api/export/batch-zip" class="btn btn-batch-export" target="_blank">Export Batch ZIP</a>
            </div>
        </div>

        <div class="options-group">
            <div class="option-row">
                <input type="checkbox" id="stealth_mode" name="stealth_mode" checked class="pointer">
                <label for="stealth_mode" class="pointer option-accent">Stealth Mode (suppress active path probes &amp; add request jitter)</label>
            </div>
            <div class="option-row">
                <input type="checkbox" id="shadow_mode" name="shadow_mode" class="pointer">
                <label for="shadow_mode" class="pointer">Include Low-Confidence Findings (retain low-entropy matches)</label>
            </div>
            <div class="option-row">
                <input type="checkbox" id="local_staging" name="local_staging" class="pointer">
                <label for="local_staging" class="pointer option-warn">Allow Local / Private Targets (127.0.0.1 &amp; private networks)</label>
            </div>
        </div>

        <details class="auth-details">
            <summary class="auth-summary">Target Authentication &amp; Engagement Headers</summary>
            <div class="mt-8">
                <label for="engagement_id" class="block-label">Engagement ID (X-Security-Engagement)</label>
                <input type="text" id="engagement_id" name="engagement_id" placeholder="CN-AUDIT-2026-X" class="full-input">
            </div>
            <div class="mt-4">
                <label for="auth_header" class="block-label">Authorization Header</label>
                <input type="password" id="auth_header" name="auth_header" autocomplete="off" placeholder="Bearer ..." class="full-input">
            </div>
            <div class="mt-8">
                <label for="auth_macros" class="block-label">Session Refresh Macros (JSON)</label>
                <textarea id="auth_macros" name="auth_macros" placeholder='[{{"method": "POST", "url": "https://api.example.com/login", "json": {{"username": "user", "password": "pass"}}, "extract_token": "token", "extract_cookies": ["session_id"]}}]' class="macro-textarea"></textarea>
            </div>
        </details>
    </form>
    """


@router.get("/input-mode", response_class=HTMLResponse)
@router.get("/ui/input-mode", response_class=HTMLResponse)
async def toggle_input_mode(
    mode: str = Query("single"),
    principal: AuthPrincipal = Depends(require_permission("status:read")),
):
    """HTMX endpoint to toggle between 'Single Target Domain' and 'Batch Domain Import'."""
    return HTMLResponse(content=_render_input_mode_panel(mode, csrf_token=principal.csrf_token))


@router.post("/scan/batch", response_class=HTMLResponse)
@router.post("/batch-scan", response_class=HTMLResponse)
async def start_batch_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    src_list_file: Optional[UploadFile] = File(None),
    batch_targets: Optional[str] = Form(None),
    src_list: Optional[str] = Form(None),
    target_url: Optional[str] = Form(None),
    shadow_mode: bool = Form(False),
    local_staging: bool = Form(False),
    auth_header: Optional[str] = Form(None),
    stealth_mode: bool = Form(True),
    engagement_id: Optional[str] = Form(None),
    auth_macros: Optional[str] = Form(None),
    principal: AuthPrincipal = Depends(require_permission("scan:run")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    """
    Ingests bulk target domains via .csv upload (src_list.csv) and/or inline comma-separated text area,
    enforces strict security sanitization, and dispatches the asynchronous multi-target scanning pipeline.
    """
    raw_segments: List[str] = []

    if src_list_file and src_list_file.filename:
        fname = os.path.basename(src_list_file.filename.replace("\\", "/").strip())
        if not fname.lower().endswith(".csv") or "\x00" in fname:
            safe_fname = html.escape(fname)
            return f"""
            <div class="log-entry error">[ERROR] Invalid File Format '{safe_fname}': Only .csv files are permitted for batch ingestion.</div>
            <div class="log-entry warning">[HALTED] Batch audit pipeline was not initiated.</div>
            """
        max_csv_bytes = 2 * 1024 * 1024
        file_bytes = await src_list_file.read(max_csv_bytes + 1)
        if len(file_bytes) > max_csv_bytes:
            return """
            <div class="log-entry error">[ERROR] Batch CSV file exceeds maximum allowed size (2MB).</div>
            <div class="log-entry warning">[HALTED] Batch audit pipeline was not initiated.</div>
            """
        file_text = file_bytes.decode("utf-8", errors="replace").strip()
        if file_text:
            raw_segments.append(file_text)

    for text_source in (batch_targets, src_list, target_url):
        if text_source and text_source.strip():
            raw_segments.append(text_source.strip())

    combined_raw = ",".join(raw_segments)

    try:
        parsed_targets = parse_src_list(combined_raw)
    except ValueError as e:
        safe_err = html.escape(redact_secrets(str(e)))
        return f"""
        <div class="log-entry error">[ERROR] Invalid Batch Target Input: {safe_err}</div>
        <div class="log-entry warning">[HALTED] Batch audit pipeline was not initiated. Please verify target syntax and retry.</div>
        """

    parsed_auth_macros = []
    if auth_macros:
        try:
            parsed_auth_macros = json.loads(auth_macros)
        except json.JSONDecodeError:
            pass

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="BATCH_SCAN_STARTED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={
            "target_count": len(parsed_targets),
            "targets": [redact_url_secrets(t) for t in parsed_targets[:10]],
            "local_staging": local_staging,
            "stealth_mode": stealth_mode,
        },
    )

    background_tasks.add_task(
        run_batch_scan_pipeline,
        targets=parsed_targets,
        shadow_mode=shadow_mode,
        local_staging=local_staging,
        auth_header=auth_header,
        stealth_mode=stealth_mode,
        engagement_id=engagement_id,
        auth_macros=parsed_auth_macros
    )

    safe_preview = html.escape(", ".join(redact_url_secrets(t) for t in parsed_targets[:5]))
    if len(parsed_targets) > 5:
        safe_preview += f" (+{len(parsed_targets) - 5} more)"

    return HTMLResponse(
        content=f"""
        <div class="log-entry info">[BATCH STARTED] Queued {len(parsed_targets)} validated target domains: {safe_preview}</div>
        <div class="log-entry info">[SCANNER] Batch scan started — writing outputs to Output/Targ001..Targ{len(parsed_targets):03d}</div>
        """,
        headers={"HX-Trigger": "scanEngaged"},
    )


@router.post("/scan", response_class=HTMLResponse)
async def start_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    target_url: Optional[str] = Form(None),
    input_mode: Optional[str] = Form("single"),
    src_list_file: Optional[UploadFile] = File(None),
    batch_targets: Optional[str] = Form(None),
    src_list: Optional[str] = Form(None),
    shadow_mode: bool = Form(False),
    local_staging: bool = Form(False),
    auth_header: Optional[str] = Form(None),
    stealth_mode: bool = Form(True),
    engagement_id: Optional[str] = Form(None),
    auth_macros: Optional[str] = Form(None),
    principal: AuthPrincipal = Depends(require_permission("scan:run")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    """
    Receives target web URL (or batch input) from UI form and starts background audit pipeline.
    """
    has_batch_file = bool(src_list_file and src_list_file.filename)
    has_batch_text = bool((batch_targets and batch_targets.strip()) or (src_list and src_list.strip()))
    is_comma_list = bool(target_url and "," in target_url)

    if str(input_mode).lower().strip() == "batch" or has_batch_file or has_batch_text or is_comma_list:
        return await start_batch_scan(
            request=request,
            background_tasks=background_tasks,
            src_list_file=src_list_file,
            batch_targets=batch_targets,
            src_list=src_list,
            target_url=target_url if is_comma_list or str(input_mode).lower().strip() == "batch" else None,
            shadow_mode=shadow_mode,
            local_staging=local_staging,
            auth_header=auth_header,
            stealth_mode=stealth_mode,
            engagement_id=engagement_id,
            auth_macros=auth_macros,
            principal=principal,
            _=principal,
        )

    clean_url = (target_url or "").strip()
    if not clean_url:
        return """
        <div class="log-entry error">[ERROR] Invalid Target URL: Target URL cannot be empty.</div>
        <div class="log-entry warning">[HALTED] Audit pipeline was not initiated. Please verify target URL syntax and retry.</div>
        """
    safe_display = html.escape(redact_url_secrets(clean_url))

    parsed_auth_macros = []
    if auth_macros:
        try:
            parsed_auth_macros = json.loads(auth_macros)
        except json.JSONDecodeError:
            pass

    try:
        scanner = WebScanner(
            target_url=clean_url,
            shadow_mode=shadow_mode,
            local_staging=local_staging,
            auth_header=auth_header,
            stealth_mode=stealth_mode,
            engagement_id=engagement_id,
            auth_macros=parsed_auth_macros
        )
    except ValueError as e:
        safe_err = html.escape(redact_secrets(str(e)))
        return f"""
        <div class="log-entry error">[ERROR] Invalid Target URL: {safe_err}</div>
        <div class="log-entry warning">[HALTED] Audit pipeline was not initiated. Please verify target URL syntax and retry.</div>
        """

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="SCAN_STARTED",
        resource=redact_url_secrets(scanner.target_url),
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"local_staging": local_staging, "stealth_mode": stealth_mode, "shadow_mode": shadow_mode},
    )

    background_tasks.add_task(scanner.run_pipeline)

    return HTMLResponse(
        content=f"""
        <div class="log-entry info">[TARGET ENGAGED] {safe_display}</div>
        <div class="log-entry info">[SCANNER] Scan started — streaming live logs...</div>
        """,
        headers={"HX-Trigger": "scanEngaged"},
    )

@router.get("/stream-logs-sse")
async def stream_logs_sse(
    request: Request,
    _: AuthPrincipal = Depends(require_permission("status:read")),
):
    """
    Yields real-time structured JSON log/result events via Server-Sent Events (SSE).
    """
    queue: asyncio.Queue = asyncio.Queue()
    LOG_SUBSCRIBERS.add(queue)

    async def event_generator():
        try:
            with logs_lock:
                for entry in list(SCAN_LOGS):
                    single_line_entry = entry.replace("\r", "").replace("\n", " ")
                    yield f"data: {single_line_entry}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    entry = await asyncio.wait_for(queue.get(), timeout=15.0)
                    single_line_entry = entry.replace("\r", "").replace("\n", " ")
                    yield f"data: {single_line_entry}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            LOG_SUBSCRIBERS.discard(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )

@router.get("/stream-logs")
async def stream_logs(_: AuthPrincipal = Depends(require_permission("status:read"))):
    """Atomically consume and ship structured JSON logs for legacy HTTP polling fallbacks."""
    with logs_lock:
        logs_to_ship = list(SCAN_LOGS)
        SCAN_LOGS.clear()
    return JSONResponse(content={"events": [json.loads(x) if x.startswith("{") else {"type": "log", "level": "info", "message": x} for x in logs_to_ship]})

@router.get("/status")
async def get_status(_: AuthPrincipal = Depends(require_permission("status:read"))):
    return {"status": "ready", "system": "BlackRoute-Web v1.0", "streaming": "SSE"}

@router.get("/engines-status", response_class=HTMLResponse)
async def engines_status(_: AuthPrincipal = Depends(require_permission("status:read"))):
    """Returns real-time health badges for the polyglot engine stack without inline styles."""
    rust_spider = engine_available("web_spider")
    go_graph = engine_available("surface_graph")

    def badge(name: str, lang: str, active: bool) -> str:
        cls = "engine-badge engine-badge-active" if active else "engine-badge engine-badge-fallback"
        status_text = "ACTIVE" if active else "FALLBACK (PY)"
        return f'<span class="{cls}">[{lang}] {name}: {status_text}</span>'

    html_out = '<div class="engine-badge-row">'
    html_out += badge("Web Spider", "Rust", rust_spider)
    html_out += badge("Surface Graph", "Go", go_graph)
    html_out += '<span class="engine-badge engine-badge-active">[Python] DAST &amp; SSE: ONLINE</span>'
    html_out += '</div>'
    return html_out

@router.get("/export/stix")
async def export_stix(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate authentic STIX 2.1 JSON bundle from recent web audit findings."""
    scan, findings, _ = get_latest_scan_findings()
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    target = redact_url_secrets(scan.get("target_url", "unknown_target")) if scan else "active_session"
    bundle_id = f"bundle--{uuid.uuid4()}"
    report_id = f"report--{uuid.uuid4()}"

    stix_objects = []
    object_refs = []

    for f in findings:
        vuln_id = f"vulnerability--{uuid.uuid4()}"
        object_refs.append(vuln_id)

        sev = f.get("severity", "LOW")
        cat = f.get("category", "WEB")
        title = redact_secrets(str(f.get("title", "Web Security Finding")))
        endpoint = redact_url_secrets(str(f.get("endpoint", target)))

        vuln_obj = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vuln_id,
            "created": now_iso,
            "modified": now_iso,
            "name": f"BlackRoute-Web: {title} on {endpoint}",
            "description": redact_secrets(str(f.get("description", ""))),
            "labels": ["web-application-security", sev.lower(), cat.lower()],
            "confidence": int(float(f.get("confidence", 1.0)) * 100),
            "external_references": [
                {
                    "source_name": "BlackRoute-Web Security Engine",
                    "description": f"Audited Endpoint: {endpoint} | PoC: {redact_secrets(str(f.get('curl_command', '')))}"
                }
            ]
        }
        stix_objects.append(vuln_obj)

    report_obj = {
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": now_iso,
        "modified": now_iso,
        "name": f"BlackRoute-Web Security Assessment: {target}",
        "description": f"Dynamic web application attack surface and security posture audit for {target}.",
        "published": now_iso,
        "report_types": ["vulnerability", "attack-surface", "reconnaissance"],
        "object_refs": object_refs
    }
    stix_objects.insert(0, report_obj)

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "stix_2_1", "objects": len(stix_objects)},
    )

    return JSONResponse(
        content={"type": "bundle", "id": bundle_id, "objects": stix_objects},
        headers={"Content-Disposition": "attachment; filename=blackroute_web_stix_2_1.json"}
    )

@router.get("/export/taxii")
async def export_taxii(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate TAXII 2.1 collection envelope containing web security indicators."""
    scan, findings, _ = get_latest_scan_findings()
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    taxii_envelope = {
        "more": False,
        "next": "",
        "objects": [
            {
                "id": f"indicator--{uuid.uuid4()}",
                "type": "indicator",
                "spec_version": "2.1",
                "created": now_iso,
                "modified": now_iso,
                "name": f"Web Threat Indicator: {redact_secrets(str(f.get('title')))}",
                "description": (
                    f"Category: {f.get('category')} | Severity: {f.get('severity')} | "
                    f"Endpoint: {redact_url_secrets(str(f.get('endpoint')))} | "
                    f"PoC: {redact_secrets(str(f.get('curl_command', '')))}"
                ),
                "pattern": f"[network-traffic:dst_ref.value = '{redact_url_secrets(str(f.get('endpoint')))}']",
                "pattern_type": "stix"
            }
            for f in findings
        ]
    }
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "taxii_2_1", "objects": len(taxii_envelope["objects"])},
    )
    return JSONResponse(
        content=taxii_envelope,
        headers={"Content-Disposition": "attachment; filename=blackroute_web_taxii_collection.json"}
    )

def _report_data_from_scan(
    scan: Dict[str, Any],
    findings: List[Dict[str, Any]],
    endpoints: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build unified report_data dictionary from persisted SQLite scan telemetry."""
    from app.core.engine_bridge import _is_sensitive_route, _python_fallback_surface_graph

    if not scan.get("risk_score"):
        risk_score = _python_fallback_surface_graph(
            [e["url"] for e in endpoints if e.get("url")],
            {},
            "",
            findings=findings,
        ).get("risk_score", 15)
    else:
        risk_score = int(scan["risk_score"])

    sensitive_routes = scan.get("sensitive_routes")
    if not sensitive_routes:
        sensitive_routes = [
            e["url"] for e in endpoints
            if e.get("url") and _is_sensitive_route(e["url"])
        ]

    return {
        "target_url": scan.get("target_url", ""),
        "scan_completed": scan.get("scan_completed") or scan.get("timestamp", ""),
        "scan_profile": scan.get("scan_profile", ""),
        "initial_http_status": scan.get("initial_http_status", 0),
        "scan_duration": scan.get("scan_duration", 0.0),
        "engine_mode": scan.get("engine_mode", ""),
        "crawl_notes": scan.get("crawl_notes", ""),
        "pages_crawled": scan.get("pages_crawled", 0),
        "endpoints_found": scan.get("endpoints_found", 0),
        "findings": findings,
        "technologies": scan.get("technologies") or [],
        "sensitive_routes": sensitive_routes,
        "risk_score": risk_score,
    }


@router.post("/scans/{scan_id}/report")
async def generate_report_for_scan(
    scan_id: int,
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("report:generate")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    """
    Decoupled on-demand VIDS PDF report compiler for any historical or completed scan.
    Saves generated PDFs to restricted settings.REPORTS_DIR (never public /static/).
    """
    scan, findings, endpoints = get_scan_by_id(scan_id)
    if not scan:
        return JSONResponse(status_code=404, content={"error": f"Scan ID {scan_id} not found."})

    report_data = _report_data_from_scan(scan, findings, endpoints)
    reports_root = settings.REPORTS_DIR.resolve()
    os.makedirs(reports_root, mode=0o700, exist_ok=True)

    loop = asyncio.get_running_loop()
    report_file = await loop.run_in_executor(
        None,
        generate_web_report,
        report_data,
        str(reports_root)
    )
    try:
        pdf_p = resolve_sandboxed_path(reports_root, sanitize_filename(report_file, allowed_extensions=(".pdf",)))
        if pdf_p.exists() and not pdf_p.is_symlink():
            os.chmod(pdf_p, 0o600)
    except (ValueError, OSError):
        pass
    update_scan_report_file(scan_id, report_file)

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="REPORT_GENERATED",
        resource=f"/api/scans/{scan_id}/report",
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"scan_id": scan_id, "report_file": report_file},
    )

    return JSONResponse({
        "status": "success",
        "scan_id": scan_id,
        "report_file": report_file,
        "download_url": f"/api/reports/{report_file}"
    })


@router.get("/reports/{filename}")
async def download_generated_report(
    filename: str,
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Serve generated VIDS PDF audit reports from restricted REPORTS_DIR behind auth & RBAC."""
    try:
        safe_name = sanitize_filename(filename, allowed_extensions=(".pdf",))
        report_path = resolve_sandboxed_path(settings.REPORTS_DIR, safe_name)
    except ValueError:
        return JSONResponse(status_code=400, content={"error": "Invalid report filename"})

    if not report_path.is_file() or report_path.is_symlink():
        return JSONResponse(status_code=404, content={"error": "Report file not found."})

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "pdf", "filename": safe_name},
    )
    return FileResponse(
        path=str(report_path),
        media_type="application/pdf",
        filename=safe_name,
    )


@router.get("/export/report-latest")
async def export_latest_report(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generates (if needed) and serves the PDF audit report for the most recent scan."""
    scan, findings, endpoints = get_latest_scan_findings()
    if not scan:
        return JSONResponse(status_code=404, content={"error": "No scan records found."})

    reports_root = settings.REPORTS_DIR.resolve()
    os.makedirs(reports_root, mode=0o700, exist_ok=True)
    raw_report_file = scan.get("report_file")
    if raw_report_file:
        try:
            safe_report = sanitize_filename(str(raw_report_file), allowed_extensions=(".pdf",))
            report_pdf = resolve_sandboxed_path(reports_root, safe_report)
            if report_pdf.is_file() and not report_pdf.is_symlink():
                record_audit_event(
                    actor=principal.username,
                    role=principal.role,
                    action="EXPORT_DOWNLOADED",
                    resource=request.url.path,
                    source_ip=get_client_ip(request),
                    outcome="ALLOW",
                    details={"format": "pdf", "filename": safe_report},
                )
                return FileResponse(path=str(report_pdf), media_type="application/pdf", filename=safe_report)
        except ValueError:
            pass

    report_data = _report_data_from_scan(scan, findings, endpoints)
    loop = asyncio.get_running_loop()
    report_file = await loop.run_in_executor(
        None,
        generate_web_report,
        report_data,
        str(reports_root),
    )
    safe_dl = sanitize_filename(report_file, allowed_extensions=(".pdf",))
    report_pdf = resolve_sandboxed_path(reports_root, safe_dl)
    if report_pdf.exists() and not report_pdf.is_symlink():
        os.chmod(report_pdf, 0o600)
    update_scan_report_file(scan["id"], safe_dl)

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "pdf", "filename": safe_dl, "scan_id": scan["id"]},
    )
    return FileResponse(path=str(report_pdf), media_type="application/pdf", filename=safe_dl)

@router.get("/poc/{filename:path}")
async def download_poc(
    filename: str,
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Serve HTML PoC files for download with strict filename & sandbox boundary validation."""
    try:
        safe_filename = sanitize_filename(filename, allowed_extensions=(".html",))
    except ValueError:
        return JSONResponse(status_code=400, content={"error": "Invalid filename"})
    
    scan, findings, _ = get_latest_scan_findings()
    if not scan:
        return JSONResponse(status_code=404, content={"error": "No scan records found."})
    
    poc_content = None
    for finding in findings:
        if finding.get("html_poc") == safe_filename and "html_poc_content" in finding:
            poc_content = finding["html_poc_content"]
            break
    
    escaped_filename = html.escape(safe_filename)
    if not poc_content:
        poc_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>HTML PoC - {escaped_filename}</title>
</head>
<body>
    <div>
        <h2>Proof of Concept File</h2>
        <p>This is a demonstration file for security testing purposes only.</p>
        <p>File: {escaped_filename}</p>
    </div>
    <p>Note: The specific PoC content was not found in the latest scan. This is a placeholder.</p>
</body>
</html>"""

    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "html_poc", "filename": safe_filename},
    )
    return HTMLResponse(content=poc_content, headers={
        "Content-Disposition": f"attachment; filename={safe_filename}",
        "Content-Type": "text/html; charset=utf-8",
        "X-Content-Type-Options": "nosniff"
    })

def _generate_sarif_rule_id(finding: Dict[str, Any]) -> str:
    """Generate unique, deterministic SARIF rule ID based on check type to prevent CI/CD parser collisions."""
    # Check if finding already explicitly assigns a rule ID
    if finding.get("rule_id"):
        return str(finding["rule_id"])

    category = str(finding.get("category", "GENERAL")).upper()
    title = str(finding.get("title", "")).upper()
    description = str(finding.get("description", "")).upper()
    
    # 1. CSP checks (regardless of whether category is HEADERS or CSP)
    if "CSP" in title or "CSP" in category or "CONTENT-SECURITY-POLICY" in title or "CONTENT-SECURITY-POLICY" in description:
        if "UNSAFE-INLINE" in title or "INLINE" in title or "UNSAFE-INLINE" in description:
            return "BR-CSP-INLINE"
        elif "UNSAFE-EVAL" in title or "EVAL" in title or "UNSAFE-EVAL" in description:
            return "BR-CSP-EVAL"
        elif "MISSING" in title or "ABSENT" in title:
            return "BR-CSP-MISSING"
        elif "WILDCARD" in title or "*" in title:
            return "BR-CSP-WILDCARD"
        return "BR-CSP-GENERAL"
    
    # 2. Cookie checks
    if "COOKIE" in category or "COOKIE" in title:
        if "SECURE" in title:
            return "BR-COOKIE-SECURE"
        elif "HTTPONLY" in title:
            return "BR-COOKIE-HTTPONLY"
        elif "SAMESITE" in title:
            return "BR-COOKIE-SAMESITE"
        elif "INSECURE HTTP" in title or "CLEARTEXT" in title:
            return "BR-COOKIE-CLEARTEXT"
        elif "EXPIRATION" in title or "EXPIRES" in description:
            return "BR-COOKIE-EXPIRATION"
        return "BR-COOKIE-GENERAL"
    
    # 3. HTTP Header checks
    if "HSTS" in title or "STRICT-TRANSPORT" in title or "STRICT-TRANSPORT" in description:
        return "BR-HEADER-HSTS"
    elif "CLICKJACKING" in title or "X-FRAME" in title or "FRAME-ANCESTORS" in title:
        return "BR-HEADER-XFRAME"
    elif "SNIFF" in title or "X-CONTENT-TYPE-OPTIONS" in title:
        return "BR-HEADER-NOSNIFF"
    elif "REFERRER" in title or "REFERRER-POLICY" in title:
        return "BR-HEADER-REFERRER"
    elif "PERMISSIONS" in title or "FEATURE-POLICY" in title:
        return "BR-HEADER-PERMISSIONS"
    elif "SERVER BANNER" in title or "BANNER" in title:
        return "BR-HEADER-BANNER"
    elif "X-POWERED-BY" in title:
        return "BR-HEADER-POWEREDBY"
    elif "HEADER" in category:
        return "BR-HEADER-GENERAL"
    
    # 4. CORS checks
    if "CORS" in title or "CORS" in description or "ORIGIN" in title:
        if "WILDCARD" in title or "*" in description:
            return "BR-CORS-WILDCARD"
        elif "CREDENTIAL" in title or "CREDENTIAL" in description:
            return "BR-CORS-CREDENTIALS"
        elif "REFLECTION" in title or "DYNAMIC" in title:
            return "BR-CORS-REFLECTION"
        return "BR-CORS-GENERAL"
    
    # 5. DOM XSS checks
    if "DOM" in category or "XSS" in category:
        if "POSTMESSAGE" in title or "MESSAGE" in title:
            return "BR-DOM-POSTMESSAGE"
        elif "INNERHTML" in title or "DIRECT SOURCE TO SINK" in title:
            return "BR-DOM-INNERHTML"
        elif "EVAL" in title:
            return "BR-DOM-EVAL"
        elif "SINK & SOURCE" in title:
            return "BR-DOM-SINK-SOURCE"
        return "BR-DOM-GENERAL"
    
    # 6. Secrets checks
    if "SECRET" in category:
        if "AWS" in title or "AKIA" in description:
            return "BR-SECRET-AWS"
        elif "STRIPE" in title or "SK_LIVE" in description:
            return "BR-SECRET-STRIPE"
        elif "OPENAI" in title or "SK-" in description:
            return "BR-SECRET-OPENAI"
        elif "GITHUB" in title or "GHP_" in description:
            return "BR-SECRET-GITHUB"
        elif "GOOGLE" in title or "AIZA" in description:
            return "BR-SECRET-GOOGLE"
        elif "JWT" in title:
            return "BR-SECRET-JWT"
        return "BR-SECRET-GENERAL"
    
    # 7. API exposure checks
    if "API" in category:
        if "GRAPHQL" in title:
            if "HARDENED" in title or "PROTECTED" in title:
                return "BR-API-GRAPHQL-HARDENED"
            return "BR-API-GRAPHQL-INTROSPECTION"
        elif "SWAGGER" in title or "OPENAPI" in title:
            return "BR-API-SWAGGER"
        elif "GIT" in title:
            return "BR-API-GIT"
        elif "ENV" in title:
            return "BR-API-ENV"
        elif "ACTUATOR" in title:
            return "BR-API-ACTUATOR"
        elif "LOGIN" in title or "AUTH" in title:
            if "HARDENED" in title:
                return "BR-API-LOGIN-HARDENED"
            return "BR-API-LOGIN"
        return "BR-API-GENERAL"
    
    return "BR-GENERAL-FINDING"

def _build_sarif_report(scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Construct authentic SARIF 2.1.0 document with deterministic rule IDs."""
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tool_name = "BlackRoute-Web"
    tool_version = "1.0"
    
    severity_map = {
        "CRITICAL": "error",
        "HIGH": "error", 
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "none"
    }
    
    sarif_results = []
    rule_definitions = {}
    
    for finding in findings:
        severity = finding.get("severity", "INFO")
        sarif_level = severity_map.get(severity, "none")
        rule_id = _generate_sarif_rule_id(finding)
        
        if rule_id not in rule_definitions:
            rule_definitions[rule_id] = {
                "id": rule_id,
                "name": finding.get("title", "Security Finding"),
                "shortDescription": {
                    "text": finding.get("title", "Security Finding")
                },
                "fullDescription": {
                    "text": finding.get("description", "")
                },
                "help": {
                    "text": finding.get("remediation", "Review and address the security issue.")
                },
                "defaultConfiguration": {
                    "level": sarif_level
                },
                "properties": {
                    "category": finding.get("category", "GENERAL"),
                    "severity": severity,
                    "confidence": finding.get("confidence", 1.0)
                }
            }
        
        result = {
            "ruleId": rule_id,
            "level": sarif_level,
            "message": {
                "text": redact_secrets(str(finding.get("title", "Security Finding")))
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": redact_url_secrets(str(finding.get("endpoint", scan.get("target_url", "https://target.domain/"))))
                        },
                        "region": {
                            "startLine": 1,
                            "startColumn": 1
                        }
                    }
                }
            ],
            "codeFlows": [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {
                                                "uri": redact_url_secrets(str(finding.get("endpoint", scan.get("target_url", "https://target.domain/"))))
                                            },
                                            "region": {
                                                "startLine": 1,
                                                "startColumn": 1
                                            }
                                        },
                                        "message": {
                                            "text": redact_secrets(str(finding.get("description", "")))
                                        }
                                    }
                                }
                            ]
                        }
                    ]
                }
            ],
            "fixes": [
                {
                    "description": {
                        "text": finding.get("remediation", "Review and address the security issue.")
                    }
                }
            ],
            "properties": {
                "category": finding.get("category", "GENERAL"),
                "confidence": finding.get("confidence", 1.0),
                "curl_command": redact_secrets(str(finding.get("curl_command", ""))),
                "evidence": redact_secrets(str(finding.get("evidence", "")))
            }
        }
        sarif_results.append(result)
    
    sarif_rules = list(rule_definitions.values())
    
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/CyberNestLabs/BlackRoute-Web",
                        "rules": sarif_rules
                    }
                },
                "invocations": [
                    {
                        "startTimeUtc": now_iso,
                        "endTimeUtc": now_iso,
                        "toolExecutionNotifications": []
                    }
                ],
                "results": sarif_results,
                "automationDetails": {
                    "id": f"scan-{scan.get('id', 'latest')}",
                    "description": {
                        "text": f"BlackRoute-Web security scan of {scan.get('target_url', '')}"
                    }
                }
            }
        ]
    }

@router.get("/export/sarif")
async def export_sarif(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate SARIF (Static Analysis Results Interchange Format) for CI/CD integration from latest scan."""
    scan, findings, _ = get_latest_scan_findings()
    if not scan:
        return JSONResponse(status_code=404, content={"error": "No scan records found."})
    
    sarif_report = _build_sarif_report(scan, findings)
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "sarif", "scan_id": scan.get("id")},
    )
    return JSONResponse(
        content=sarif_report,
        headers={"Content-Disposition": "attachment; filename=blackroute_web_sarif.json"}
    )

@router.get("/scans/{scan_id}/export/sarif")
async def export_scan_sarif(
    scan_id: int,
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate SARIF for a specific scan ID."""
    scan, findings, _ = get_scan_by_id(scan_id)
    if not scan:
        return JSONResponse(status_code=404, content={"error": f"Scan ID {scan_id} not found."})
    
    sarif_report = _build_sarif_report(scan, findings)
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "sarif", "scan_id": scan_id},
    )
    return JSONResponse(
        content=sarif_report,
        headers={"Content-Disposition": f"attachment; filename=blackroute_web_sarif_scan_{scan_id}.json"}
    )

def _build_markdown_triage(scan: Dict[str, Any], findings: List[Dict[str, Any]], endpoints: List[Dict[str, Any]]) -> str:
    """Build standardized, pre-formatted Bug Bounty & Triage submission report in Markdown ready for HackerOne/Jira."""
    from Sources.Utilities.vids_pdf_gen import build_bug_bounty_markdown_triage
    return build_bug_bounty_markdown_triage(scan, findings, endpoints)

@router.get("/scans/{scan_id}/export/markdown")
async def export_markdown_triage(
    scan_id: int,
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate a triage summary in Markdown format for HackerOne, Jira, or GitHub Issues."""
    scan, findings, endpoints = get_scan_by_id(scan_id)
    if not scan:
        return JSONResponse(status_code=404, content={"error": f"Scan ID {scan_id} not found."})
    
    markdown_content = _build_markdown_triage(scan, findings, endpoints)
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "markdown", "scan_id": scan_id},
    )
    return Response(
        content=markdown_content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=blackroute_triage_scan_{scan_id}.md"}
    )

@router.get("/export/markdown")
async def export_latest_markdown_triage(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Generate a triage summary in Markdown format for the latest scan."""
    scan, findings, endpoints = get_latest_scan_findings()
    if not scan:
        return JSONResponse(status_code=404, content={"error": "No scan records found."})
    
    raw_id = str(scan.get("id", "latest"))
    safe_id = re.sub(r"[^A-Za-z0-9_\-]", "", raw_id) or "latest"
    markdown_content = _build_markdown_triage(scan, findings, endpoints)
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "markdown", "scan_id": safe_id},
    )
    return Response(
        content=markdown_content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=blackroute_triage_scan_{safe_id}.md"}
    )


def compile_batch_zip_archive(base_output_dir: Optional[Path] = None) -> Optional[bytes]:
    """
    Compile an in-memory ZIP archive containing all Output/Targ00N/ sub-directory reports
    (Markdown triage summaries and VIDS PDF audit reports).
    Maintains zero-footprint memory safety by streaming directly from memory buffer,
    and enforces strict path traversal and symlink boundaries.
    """
    out_root = (Path(base_output_dir) if base_output_dir else settings.OUTPUT_DIR).resolve()
    if not out_root.exists() or out_root.is_symlink():
        return None

    targ_dirs = sorted(
        [
            d for d in out_root.iterdir()
            if not d.is_symlink()
            and d.is_dir()
            and re.fullmatch(r"Targ\d+", d.name)
            and d.resolve().is_relative_to(out_root)
        ],
        key=lambda p: p.name
    )
    if not targ_dirs:
        return None

    buf = io.BytesIO()
    files_added = 0
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for t_dir in targ_dirs:
            for file_path in sorted(t_dir.rglob("*")):
                if file_path.is_symlink() or not file_path.is_file():
                    continue
                resolved_file = file_path.resolve()
                if not resolved_file.is_relative_to(out_root):
                    continue
                if resolved_file.suffix.lower() not in (".md", ".pdf"):
                    continue
                rel_to_out = resolved_file.relative_to(out_root)
                if ".." in rel_to_out.parts:
                    continue
                arcname = str(Path("Output") / rel_to_out)
                zf.write(resolved_file, arcname=arcname)
                files_added += 1

    if files_added == 0:
        return None

    return buf.getvalue()


async def _build_batch_zip_response(request: Request, principal: AuthPrincipal) -> Response:
    zip_bytes = compile_batch_zip_archive(settings.OUTPUT_DIR)

    if not zip_bytes:
        scan, findings, endpoints = get_latest_scan_findings()
        if scan:
            report_data = _report_data_from_scan(scan, findings, endpoints)
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                generate_target_output_artifacts,
                1,
                scan["id"],
                report_data,
                findings,
                endpoints,
                settings.OUTPUT_DIR,
                scan.get("report_file", "")
            )
            zip_bytes = compile_batch_zip_archive(settings.OUTPUT_DIR)

    if not zip_bytes:
        return JSONResponse(
            status_code=404,
            content={"error": "No batch scan output artifacts found in Output/ directory."}
        )

    now_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_filename = f"BlackRoute_Batch_Reports_{now_tag}.zip"
    record_audit_event(
        actor=principal.username,
        role=principal.role,
        action="EXPORT_DOWNLOADED",
        resource=request.url.path,
        source_ip=get_client_ip(request),
        outcome="ALLOW",
        details={"format": "batch_zip", "filename": zip_filename},
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={zip_filename}"}
    )


@router.get("/export/batch-zip")
async def export_batch_zip(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
):
    """Download a compiled ZIP archive containing Output/Targ001..Output/Targ00N artifacts."""
    return await _build_batch_zip_response(request, principal)


@router.post("/export/batch-zip")
async def export_batch_zip_post(
    request: Request,
    principal: AuthPrincipal = Depends(require_permission("export:data")),
    _: AuthPrincipal = Depends(verify_csrf),
):
    """CSRF-protected POST handler for batch ZIP export."""
    return await _build_batch_zip_response(request, principal)


@router.get("/compliance/cmmc")
@router.get("/compliance/stig")
async def export_cmmc_stig_compliance(_: AuthPrincipal = Depends(require_permission("compliance:read"))):
    """Exports measured runtime security posture facts without unsupported compliance pass/score assertions."""
    return JSONResponse(content=get_security_posture_report())


@router.get("/network-sense")
async def export_network_sense(_: AuthPrincipal = Depends(require_permission("compliance:read"))):
    """Observe local network interfaces without asserting unverified 802.11w PMF enforcement."""
    return JSONResponse(content=sense_network_medium_802())


@router.get("/sbom/cyclonedx")
async def export_sbom_cyclonedx(_: AuthPrincipal = Depends(require_permission("compliance:read"))):
    sbom_path = Path(settings.BASE_DIR) / "SBOM.cyclonedx.json"
    if sbom_path.is_file() and not sbom_path.is_symlink():
        return JSONResponse(content=json.loads(sbom_path.read_text(encoding="utf-8")))
    return JSONResponse(content={"bomFormat": "CycloneDX", "specVersion": "1.5", "status": "pending_build"})


@router.get("/sbom/spdx")
async def export_sbom_spdx(_: AuthPrincipal = Depends(require_permission("compliance:read"))):
    sbom_path = Path(settings.BASE_DIR) / "SBOM.spdx.json"
    if sbom_path.is_file() and not sbom_path.is_symlink():
        return JSONResponse(content=json.loads(sbom_path.read_text(encoding="utf-8")))
    return JSONResponse(content={"spdxVersion": "SPDX-2.3", "status": "pending_build"})


@router.get("/audit-events")
async def get_audit_events(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: AuthPrincipal = Depends(require_permission("audit:view")),
):
    """Return durable structured audit events (admin only)."""
    return JSONResponse(content={"events": list_audit_events(limit=limit, offset=offset)})


@router.get("/audit-events/verify")
async def get_audit_chain_verification(
    _: AuthPrincipal = Depends(require_permission("audit:view")),
):
    """Verify hash-chain and ECDSA-P256 signatures across all durable audit records (admin only)."""
    return JSONResponse(content=verify_audit_chain())

