import os
import sys
import tempfile
from pathlib import Path

_WARNED_FALLBACK_PATHS: set[str] = set()


def _fallback_cache_root() -> Path:
    custom = os.environ.get("BLACKROUTE_CACHE_DIR", "").strip()
    base = Path(custom) if custom else (Path.home() / ".cache" / "blackroute_web")
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base


def _warn_permission_fallback(default_target: Path, fallback_target: Path) -> None:
    key = str(default_target)
    if key in _WARNED_FALLBACK_PATHS:
        return
    _WARNED_FALLBACK_PATHS.add(key)
    print(
        f"[WARN] Default path '{default_target}' is not writable by UID {os.getuid()}; "
        f"falling back to '{fallback_target}'. To restore project-local storage, run: "
        "sudo chown -R $(whoami) data blackroute_web.db",
        file=sys.stderr,
    )


def _resolve_writable_dir(default_dir: Path, fallback_subdir: str) -> Path:
    """Use default_dir when accessible, or fall back to user enclave cache if root-owned."""
    if default_dir.exists():
        if os.access(default_dir, os.R_OK | os.W_OK | os.X_OK):
            return default_dir
    elif default_dir.parent.exists() and os.access(default_dir.parent, os.W_OK | os.X_OK):
        return default_dir
    fallback = _fallback_cache_root() / fallback_subdir
    fallback.mkdir(parents=True, exist_ok=True, mode=0o700)
    _warn_permission_fallback(default_dir, fallback)
    return fallback


def _resolve_writable_file(default_file: Path, fallback_name: str) -> Path:
    """Use default_file when accessible, or fall back to user enclave cache if root-owned."""
    if default_file.exists():
        if os.access(default_file, os.R_OK | os.W_OK):
            return default_file
    elif default_file.parent.exists() and os.access(default_file.parent, os.W_OK | os.X_OK):
        return default_file
    fallback = _fallback_cache_root() / fallback_name
    _warn_permission_fallback(default_file, fallback)
    return fallback

def resource_path(relative_path: str) -> str:
    """Get absolute path to resource, works for dev and for PyInstaller. Enforces base directory confinement."""
    if "\x00" in str(relative_path):
        raise ValueError("Null byte detected in resource path.")
    try:
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_path = Path(sys._MEIPASS).resolve()
    except Exception:
        base_path = Path(__file__).resolve().parent.parent.parent
    rel_clean = str(relative_path).strip()
    if rel_clean in ("", "."):
        return str(base_path)
    candidate = (base_path / rel_clean).resolve()
    if not candidate.is_relative_to(base_path):
        raise ValueError(f"Security Violation: Resource path '{relative_path}' escapes application root.")
    return str(candidate)


class Settings:
    # Resolve base resource directory
    BASE_DIR = Path(resource_path("."))
    STATIC_DIR = Path(os.environ.get("BLACKROUTE_STATIC_DIR", str(BASE_DIR / "app" / "static")))
    TEMPLATES_DIR = BASE_DIR / "app" / "templates"

    # Persistent Data (Next to Executable, or overridden via environment for custom VM/Docker mounts)
    if getattr(sys, 'frozen', False):
        EXEC_DIR = Path(sys.executable).parent
    else:
        EXEC_DIR = Path(__file__).resolve().parent.parent.parent

    DB_NAME = "blackroute_web.db"
    _env_db_path = os.environ.get("BLACKROUTE_DB_PATH", "").strip()
    DB_PATH = Path(_env_db_path) if _env_db_path else _resolve_writable_file(EXEC_DIR / DB_NAME, DB_NAME)
    _env_data_dir = os.environ.get("BLACKROUTE_DATA_DIR", "").strip()
    DATA_DIR = Path(_env_data_dir) if _env_data_dir else _resolve_writable_dir(EXEC_DIR / "data", "data")
    ARCHIVE_DB_PATH = Path(os.environ.get("BLACKROUTE_ARCHIVE_DB_PATH", str(DATA_DIR / "blackroute_archive.db")))
    REPORTS_DIR = Path(os.environ.get("BLACKROUTE_REPORTS_DIR", str(DATA_DIR / "reports")))
    AUDIT_DIR = Path(os.environ.get("BLACKROUTE_AUDIT_DIR", str(DATA_DIR / "audit")))
    CA_BUNDLE_PATH = os.environ.get("BLACKROUTE_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE")
    INIT_SQL_PATH = BASE_DIR / "db" / "init_db.sql"

    # Compiled Polyglot Engine Binaries (Rust / Go)
    ENGINE_BIN_DIR = EXEC_DIR / "bin"

    # Multi-Target Batch Output Directory Architecture
    OUTPUT_DIR = Path(os.environ.get("BLACKROUTE_OUTPUT_DIR", str(EXEC_DIR / "Output")))

    # Default Crawling & Analysis Limits
    CRAWL_MAX_PAGES = 35
    CRAWL_MAX_DEPTH = 3
    CRAWL_TIMEOUT = 15.0
    REQUEST_TIMEOUT = 10.0
    # Realistic Modern Browser Persona (Chrome 124 on Linux) to prevent WAF bot-blocking
    USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    MAX_JS_ASSET_SIZE = 5 * 1024 * 1024  # 5MB

    # SOC Stealth & Rate-Pacing Controls
    PROBE_CONCURRENCY_LIMIT = 2
    PROBE_JITTER_MIN = 0.25  # seconds
    PROBE_JITTER_MAX = 0.75  # seconds
    WAF_COOLDOWN_SECONDS = 5.0

    @classmethod
    def get_stealth_headers(cls, engagement_id: str = None) -> dict:
        """
        Generate modern browser L7 Client Hints and realistic navigation headers.
        Optionally injects authorized engagement tags for SOC de-escalation.
        """
        headers = {
            "User-Agent": cls.USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Sec-Ch-Ua": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Linux"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1"
        }
        if engagement_id:
            clean_id = str(engagement_id).replace("\r", "").replace("\n", "").replace("\x00", "").strip()
            if clean_id:
                headers["X-Security-Engagement"] = clean_id
                headers["X-Authorized-Audit"] = "true"
                # Targeted Akamai Edge Cache Bypass & True Origin Verification headers
                headers["Pragma"] = "akamai-x-cache-on, akamai-x-cache-remote-on, akamai-x-check-cacheable, akamai-x-get-cache-key, akamai-x-get-true-cache-key, no-cache"
                headers["Cache-Control"] = "no-cache, no-store, max-age=0"
                if ":" in clean_id:
                    prefix, token_val = clean_id.split(":", 1)
                    prefix_clean = prefix.lower().strip()
                    token_clean = token_val.strip()
                    if prefix_clean in ("staging", "akamai", "token", "edge") and token_clean:
                        headers["X-Akamai-Staging"] = "true"
                        headers["X-Akamai-Edge-Token"] = token_clean
                    else:
                        headers["X-Akamai-Staging"] = "true"
                else:
                    headers["X-Akamai-Staging"] = "true"
        return headers

settings = Settings()

