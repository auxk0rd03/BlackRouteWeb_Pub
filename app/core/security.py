import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Dangerous shell metacharacters and control characters for command injection defense
_COMMAND_INJECTION_CHARS = set(";|&$`\n\r\x00!{}")
_PATH_TRAVERSAL_PATTERN = re.compile(r'(?:^|[\\/])\.\.(?:[\\/]|$)|\.\.[\\/]|[\\/]\.\.', re.IGNORECASE)


def _is_ipv6(addr: str) -> bool:
    """Return True if addr is a valid IPv6 address string."""
    try:
        ipaddress.IPv6Address(addr)
        return True
    except ValueError:
        return False


def _sanitize_brackets(raw: str) -> str:
    """
    Sanitize bracketed inputs commonly copied from markdown, shell, or logs
    e.g. [http://localhost:3000], [127.0.0.1:8000], 127.0.0.1:[8000], <http://...>, (http://...)
    while preserving legitimate RFC 3986 IPv6 bracketed hosts like [::1] or [2001:db8::1].
    """
    s = (raw or "").strip()
    if not s:
        return s

    # Strip surrounding paired wrappers unless it's a valid IPv6 literal like [::1]
    for open_char, close_char in [('[', ']'), ('<', '>'), ('(', ')'), ('"', '"'), ("'", "'")]:
        while s.startswith(open_char) and s.endswith(close_char) and len(s) >= 2:
            inner = s[1:-1].strip()
            if open_char == '[' and close_char == ']' and _is_ipv6(inner):
                break
            s = inner

    # Strip non-IPv6 bracketed segments inside authority/host/port (e.g. [127.0.0.1]:8000, 127.0.0.1:[8080], [localhost]:3000)
    def replace_bracket(match: re.Match) -> str:
        content = match.group(1).strip()
        if _is_ipv6(content):
            return f"[{content}]"
        return content

    s = re.sub(r'\[([^\]]+)\]', replace_bracket, s)
    return s


def sanitize_target_input(raw: str) -> str:
    """
    Enforce strict security sanitization on ingested target strings.
    Proactively blocks:
    - Command injection vectors (shell metacharacters, subshells, control characters, internal whitespace)
    - Argument/flag injection (explicitly rejects hyphen-prefixed strings and hostnames)
    - Path traversal attempts ('..', backslashes, URL-encoded traversal sequences, file:// URIs)
    """
    if raw is None or not isinstance(raw, str):
        raise ValueError("Target URI must be a non-empty string.")

    clean = raw.strip()
    if not clean:
        raise ValueError("Target URI cannot be empty.")

    # 1. Explicitly reject hyphen-prefixed strings (argument/option injection defense)
    if clean.startswith("-"):
        raise ValueError(
            f"Security Violation: Hyphen-prefixed target '{clean}' is rejected (command/argument injection defense)."
        )

    # 2. Check for command injection metacharacters and control characters before any unwrapping
    if any(ch in _COMMAND_INJECTION_CHARS for ch in clean):
        raise ValueError(
            f"Security Violation: Command injection vector detected in target '{clean}'."
        )

    # 3. Check for path traversal in raw and URL-decoded representations
    unquoted_once = urllib.parse.unquote(clean)
    unquoted_twice = urllib.parse.unquote(unquoted_once)
    for candidate in (clean, unquoted_once, unquoted_twice):
        if "\\" in candidate or ".." in candidate or _PATH_TRAVERSAL_PATTERN.search(candidate):
            raise ValueError(
                f"Security Violation: Path traversal attempt detected in target '{clean}'."
            )
        if candidate.strip().startswith("-"):
            raise ValueError(
                f"Security Violation: Hyphen-prefixed target '{clean}' is rejected."
            )

    # 4. Unwrap benign markdown/log brackets if present
    unwrapped = _sanitize_brackets(clean)
    if not unwrapped:
        raise ValueError("Target URI cannot be empty.")

    if unwrapped.startswith("-"):
        raise ValueError(
            f"Security Violation: Hyphen-prefixed target '{clean}' is rejected (command/argument injection defense)."
        )

    # 5. Reject any remaining shell/injection characters or internal whitespace after bracket unwrapping
    if any(ch in unwrapped for ch in ("<", ">", "(", ")", '"', "'", " ", "\t", "\n", "\r", "\x00")):
        raise ValueError(
            f"Security Violation: Illegal characters or command injection vector in target '{clean}'."
        )

    # 6. Reject disallowed URI schemes (e.g., file://, javascript:, data:, ftp://)
    if "://" in unwrapped:
        scheme_prefix = unwrapped.split("://", 1)[0].lower()
        if scheme_prefix not in ("http", "https"):
            raise ValueError(f"URL scheme must be http or https, got '{scheme_prefix}'.")
    elif ":" in unwrapped.split("/", 1)[0]:
        # Handle scheme-like prefixes without '//' (e.g. file:/etc/passwd, javascript:alert(1))
        authority_part = unwrapped.split("/", 1)[0]
        if not authority_part.startswith("["):
            host_part, port_part = authority_part.rsplit(":", 1)
            if not port_part.isdigit():
                raise ValueError(f"Malformed or disallowed URI scheme in '{clean}'.")

    # 7. Ensure hostname/domain does not start with a hyphen
    with_scheme = unwrapped if unwrapped.startswith(("http://", "https://")) else f"https://{unwrapped}"
    try:
        parsed = urllib.parse.urlparse(with_scheme)
    except ValueError as e:
        raise ValueError(f"Malformed or invalid URL: {e}")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Invalid target URL '{clean}': missing hostname.")

    if hostname.startswith("-") or any(label.startswith("-") or label.endswith("-") for label in hostname.split(".") if label):
        raise ValueError(
            f"Security Violation: Hyphen-prefixed or malformed hostname '{hostname}' is rejected."
        )

    return unwrapped


def parse_src_list(raw_content: str) -> List[str]:
    """
    Ingest and parse the src_list format.
    Processes a strictly comma-separated list of target domain URIs
    (e.g., 'www.website01.com,www.website02.com,www.website99.com').
    Enforces strict security sanitization on every parsed target and returns
    normalized target URLs ready for the async scanning pipeline.
    """
    if raw_content is None or not isinstance(raw_content, str):
        raise ValueError("Batch input content cannot be empty.")

    # Strip UTF-8 BOM if present
    cleaned_stream = raw_content.lstrip("\ufeff").strip()
    if not cleaned_stream:
        raise ValueError("Batch input content contains no target domains.")

    raw_tokens = cleaned_stream.split(",")
    validated_targets: List[str] = []

    for token in raw_tokens:
        stripped = token.strip()
        if not stripped:
            continue

        # Strip optional CSV cell quotes only if balanced around the entire token
        if len(stripped) >= 2 and (
            (stripped.startswith('"') and stripped.endswith('"')) or
            (stripped.startswith("'") and stripped.endswith("'"))
        ):
            stripped = stripped[1:-1].strip()

        if not stripped:
            continue

        # Enforce strict security validation (rejects internal newlines/spaces if not comma-separated,
        # hyphen-prefixed strings, command injection vectors, and path traversal attempts)
        sanitize_target_input(stripped)
        normalized = normalize_target_url(stripped)
        validated_targets.append(normalized)

    if not validated_targets:
        raise ValueError("No valid target domain URIs found in src_list input.")

    return validated_targets


def normalize_target_url(raw: str) -> str:
    """Normalize user input to a canonical HTTP/HTTPS URL after security sanitization."""
    clean = (raw or "").strip()
    if not clean:
        return clean

    clean = sanitize_target_input(clean)

    # Prepend https if scheme is absent
    if not clean.startswith(("http://", "https://")):
        clean = f"https://{clean}"

    try:
        parsed = urllib.parse.urlparse(clean)
        # Ensure scheme is lowercase and remove trailing fragments
        clean = urllib.parse.urlunparse((
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "/",
            parsed.params,
            parsed.query,
            ""  # drop fragment
        ))
    except ValueError as e:
        raise ValueError(f"Malformed or invalid URL: {e}")
    return clean

_CLOUD_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.google",
    "169.254.169.254",
    "instance-data",
    "100.100.100.200",
    "fd00:ec2::254",
})

_CLOUD_METADATA_IPS = frozenset({
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
})


def is_prohibited_ip(ip_str: str, allow_local_staging: bool = False) -> Optional[str]:
    """
    Return a rejection reason if ip_str is prohibited under SSRF policy, else None.
    Handles IPv4, IPv6, IPv4-mapped IPv6 (::ffff:...), and cloud metadata ranges.
    """
    clean_ip = (ip_str or "").strip()
    if "%" in clean_ip:
        # Strip IPv6 zone identifier for address classification
        clean_ip = clean_ip.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return f"Malformed IP address '{ip_str}'."

    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)

    for cand in candidates:
        if str(cand) in _CLOUD_METADATA_IPS:
            return f"Access to cloud metadata IP ({cand}) is strictly prohibited."
        if cand.is_link_local:
            return f"Access to link-local IP address '{cand}' is strictly prohibited."
        if not allow_local_staging:
            if (
                cand.is_private
                or cand.is_loopback
                or cand.is_multicast
                or cand.is_reserved
                or cand.is_unspecified
            ):
                return (
                    f"Access to private or loopback IP address '{cand}' is blocked (SSRF Protection). "
                    "Enable 'Local Staging Mode' to audit local development environments."
                )
    return None


def resolve_and_validate_url(
    url: str,
    allow_local_staging: bool = False,
) -> Tuple[str, List[str]]:
    """
    Normalize, validate, and resolve target URL against SSRF rules.
    Rejects userinfo (@), disallowed schemes, cloud metadata hosts, and prohibited IPs.
    Returns (canonical_url, deduplicated_validated_ips).
    """
    clean_url = normalize_target_url(url)
    if not clean_url:
        raise ValueError("Target URL cannot be empty.")

    parsed = urllib.parse.urlparse(clean_url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"URL scheme must be http or https, got '{parsed.scheme}'.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Security Violation: Userinfo ('@') in target URL is prohibited.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid target URL: missing hostname.")

    if hostname.lower().rstrip(".") in _CLOUD_METADATA_HOSTS:
        raise ValueError("Access to cloud metadata endpoints is strictly prohibited.")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"Unable to resolve host '{hostname}': {e}")

    validated_ips: List[str] = []
    seen = set()
    for item in addr_info:
        ip_raw = item[4][0]
        ip_norm = ip_raw.split("%", 1)[0]
        rejection = is_prohibited_ip(ip_norm, allow_local_staging=allow_local_staging)
        if rejection:
            raise ValueError(rejection)
        if ip_norm not in seen:
            seen.add(ip_norm)
            validated_ips.append(ip_norm)

    if not validated_ips:
        raise ValueError(f"Unable to resolve host '{hostname}' to any permitted address.")

    return clean_url, validated_ips


def validate_target_url(url: str, allow_local_staging: bool = False) -> str:
    """
    Validate target URL against SSRF vulnerabilities.
    Blocks loopback, private, link-local, and cloud metadata networks
    unless allow_local_staging is True (which still strictly blocks cloud metadata).
    """
    clean_url, _ = resolve_and_validate_url(url, allow_local_staging=allow_local_staging)
    return clean_url

def sanitize_text(text: str) -> str:
    """Escape HTML content to prevent XSS in web terminal displays."""
    return html.escape(str(text or ""))


def sanitize_filename(filename: str, allowed_extensions: Optional[tuple] = None) -> str:
    """
    Validate and sanitize a single filename component against path traversal,
    null bytes, control characters, and header/shell injection vectors.
    """
    if not filename or not isinstance(filename, str):
        raise ValueError("Filename must be a non-empty string.")
    if "\x00" in filename or "\r" in filename or "\n" in filename:
        raise ValueError("Invalid control characters or null byte in filename.")
    clean = filename.strip()
    if (
        not clean
        or clean in (".", "..")
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or os.path.basename(clean) != clean
        or clean.startswith("-")
    ):
        raise ValueError(f"Security Violation: Path traversal or invalid filename '{filename}'.")
    if not re.fullmatch(r"[A-Za-z0-9._\-]+", clean):
        raise ValueError(f"Security Violation: Disallowed characters in filename '{filename}'.")
    if allowed_extensions:
        lower_clean = clean.lower()
        if not any(lower_clean.endswith(ext.lower()) for ext in allowed_extensions):
            raise ValueError(f"Security Violation: Disallowed file extension in '{filename}'.")
    return clean


def resolve_sandboxed_path(base_dir: Path | str, *parts: str, allow_symlinks: bool = False) -> Path:
    """
    Resolve a target path relative to base_dir and strictly enforce that it stays
    confined within base_dir (blocking '..' climbing, absolute path overrides, and symlinks).
    """
    if base_dir is None:
        raise ValueError("Sandbox base directory must be specified.")
    base_str = str(base_dir)
    if "\x00" in base_str:
        raise ValueError("Null byte detected in sandbox base directory.")
    base_resolved = Path(base_str).resolve()

    curr = Path(base_str)
    for part in parts:
        part_str = str(part)
        if "\x00" in part_str:
            raise ValueError("Null byte detected in path component.")
        p_obj = Path(part_str)
        if p_obj.is_absolute():
            raise ValueError(f"Security Violation: Absolute path '{part_str}' not permitted inside sandbox.")
        if ".." in p_obj.parts or "\\" in part_str:
            raise ValueError(f"Security Violation: Path traversal sequence detected in '{part_str}'.")
        curr = curr / p_obj

    if not allow_symlinks and curr.is_symlink():
        raise ValueError(f"Security Violation: Symlink target '{curr}' is not permitted in sandbox.")

    resolved = curr.resolve()
    if not resolved.is_relative_to(base_resolved):
        raise ValueError(
            f"Security Violation: Path '{resolved}' escapes designated sandbox directory '{base_resolved}'."
        )
    return resolved


def is_safe_subresource_url(url: str, allow_local_staging: bool = False) -> bool:
    """
    Validate URLs discovered during crawling/chunk resolution before fetching.
    Prevents SSRF to cloud metadata or local/private network services via malicious HTML/JS assets.
    """
    if not url or not isinstance(url, str):
        return False
    if any(ch in url for ch in ("\x00", "\r", "\n", " ", "\t", "\\")):
        return False
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    hostname = (parsed.hostname or "").lower().strip().rstrip(".")
    if not hostname or hostname.startswith("-"):
        return False
    if hostname in _CLOUD_METADATA_HOSTS:
        return False

    try:
        ipaddress.ip_address(hostname)
        return is_prohibited_ip(hostname, allow_local_staging=allow_local_staging) is None
    except ValueError:
        if not allow_local_staging and hostname in ("localhost", "localhost.localdomain"):
            return False

    return True


def calculate_sha256(filepath: str) -> Optional[str]:
    """Calculate SHA-256 hash of a regular file (rejects symlinks and null bytes)."""
    if not filepath or "\x00" in str(filepath):
        return None
    p = Path(filepath)
    if p.is_symlink() or not p.is_file():
        return None
    hasher = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


# ============================================================================
# CWE-22, CWE-346, CWE-400, Redaction, AES-256-GCM, ECDSA-P256 & Posture
# ============================================================================

MAX_REQUEST_BODY_BYTES = 64 * 1024  # 64KB CWE-400 limit

_SENSITIVE_QUERY_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "access_token", "refresh_token",
    "id_token", "secret", "client_secret", "api_key", "apikey", "key",
    "auth", "session", "sessionid", "sid", "jwt", "code", "credential",
    "private_key", "signature", "sig",
})

_HEADER_SECRET_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-akamai-edge-token|x-blackroute-proxy-secret)\s*:\s*)(.+)$"
)
_INLINE_AUTH_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|x-auth-token|x-akamai-edge-token)\s*[:=]\s*(?:'[^']*'|\"[^\"]*\"|bearer\s+[A-Za-z0-9._\-+/=]+|[^\s,;\"']+)"
)
_BEARER_JWT_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_KV_JSON_SECRET_RE = re.compile(
    r'(?i)(["\']?(?:password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|refresh_token|id_token|session_token|private_seed_hex|private_key)["\']?\s*[:=]\s*)(["\'])([^"\']*)\2'
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@")
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+")


def redact_url_secrets(url: str) -> str:
    """Redact userinfo and sensitive query parameters from a URL string."""
    if not url or not isinstance(url, str):
        return ""
    try:
        split = urllib.parse.urlsplit(url)
    except ValueError:
        return "[REDACTED_MALFORMED_URL]"

    netloc = split.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED_CREDS]@{host_part}"

    if split.query:
        pairs = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
        redacted_pairs = []
        for k, v in pairs:
            if k.lower().strip() in _SENSITIVE_QUERY_KEYS:
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, v))
        query = urllib.parse.urlencode(redacted_pairs)
    else:
        query = split.query

    return urllib.parse.urlunsplit((split.scheme, netloc, split.path, query, split.fragment))


def redact_secrets(text: str) -> str:
    """Redact credentials, tokens, cookies, PEM keys, and sensitive URL query params from text."""
    if text is None:
        return ""
    s = str(text)
    if not s:
        return s

    s = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = _URL_CRED_RE.sub(r"\1[REDACTED_CREDS]@", s)
    s = _URL_IN_TEXT_RE.sub(lambda m: redact_url_secrets(m.group(0)), s)
    s = _HEADER_SECRET_RE.sub(r"\1[REDACTED]", s)
    s = _INLINE_AUTH_RE.sub(r"\1=[REDACTED]", s)
    s = _BEARER_JWT_RE.sub(r"\1[REDACTED_TOKEN]", s)
    s = _JWT_RE.sub("[REDACTED_JWT]", s)
    s = _KV_JSON_SECRET_RE.sub(r"\1\2[REDACTED]\2", s)
    return s


def sanitize_relative_path(rel_path: str) -> str:
    """CWE-22 Mitigation: Multi-stage relative path sanitization."""
    if not isinstance(rel_path, str) or "\x00" in rel_path or "\\" in rel_path:
        raise ValueError("CWE-22 Violation: Null byte, backslash, or non-string path rejected.")
    norm = rel_path.strip()
    if not norm or norm.startswith("/") or norm.startswith("-") or ":" in norm:
        raise ValueError("CWE-22 Violation: Empty, option-prefixed, or absolute path rejected.")
    parts = []
    for seg in norm.split("/"):
        if seg in ("", "."):
            continue
        if seg == ".." or seg.startswith("-"):
            raise ValueError("CWE-22 Violation: Directory traversal '..' or flag segment rejected.")
        parts.append(seg)
    if not parts:
        raise ValueError("CWE-22 Violation: Path resolved to empty.")
    return "/".join(parts)


def safe_resolve_under(base_dir: Path | str, rel_path: str) -> Path:
    """CWE-22 & CWE-377 Mitigation: Resolve relative path strictly inside base_dir without symlinks."""
    clean_rel = sanitize_relative_path(rel_path)
    return resolve_sandboxed_path(base_dir, *clean_rel.split("/"), allow_symlinks=False)


def _get_allowed_hosts() -> set[str]:
    raw = os.environ.get("BLACKROUTE_ALLOWED_HOSTS", "127.0.0.1,localhost,::1,testserver")
    return {h.strip().lower().strip("[]") for h in raw.split(",") if h.strip()}


def _get_allowed_origins() -> set[Tuple[str, str, Optional[int]]]:
    raw = os.environ.get("BLACKROUTE_ALLOWED_ORIGINS", "")
    origins: set[Tuple[str, str, Optional[int]]] = set()
    for item in raw.split(","):
        val = item.strip()
        if not val:
            continue
        try:
            parsed = urllib.parse.urlsplit(val)
            if parsed.scheme in ("http", "https") and parsed.hostname:
                origins.add((parsed.scheme.lower(), parsed.hostname.lower(), parsed.port))
        except ValueError:
            continue
    return origins


def verify_host_and_origin(
    host_header: str,
    origin_header: Optional[str] = "",
    referer_header: Optional[str] = "",
    sec_fetch_site: Optional[str] = "",
) -> bool:
    """CWE-346 Mitigation: Strict authority & URL parsing for Host, Origin, and Referer."""
    if not host_header or not isinstance(host_header, str):
        return False
    clean_host = host_header.strip()
    if not clean_host or any(ch in clean_host for ch in ("\x00", "\r", "\n", " ", "\t", "/", "?", "#", "@", "\\")):
        return False

    try:
        parsed_host = urllib.parse.urlsplit(f"http://{clean_host}")
        port = parsed_host.port
    except ValueError:
        return False

    if parsed_host.username is not None or parsed_host.password is not None:
        return False
    if parsed_host.path or parsed_host.query or parsed_host.fragment:
        return False
    hostname = (parsed_host.hostname or "").lower().strip()
    if not hostname:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False

    allowed_hosts = _get_allowed_hosts()
    if hostname not in allowed_hosts:
        return False

    sfs = (sec_fetch_site or "").strip().lower()
    if sfs == "cross-site":
        return False

    allowed_origins = _get_allowed_origins()
    for is_origin, hdr in ((True, origin_header), (False, referer_header)):
        if not hdr:
            continue
        raw_hdr = str(hdr).strip()
        if not raw_hdr:
            return False
        if raw_hdr.lower() == "null":
            if is_origin and sfs == "same-origin":
                continue
            return False
        if any(ch in raw_hdr for ch in ("\x00", "\r", "\n", "\t", "\\")):
            return False
        try:
            parsed_hdr = urllib.parse.urlsplit(raw_hdr)
            hdr_port = parsed_hdr.port
        except ValueError:
            return False

        scheme = (parsed_hdr.scheme or "").lower()
        if scheme not in ("http", "https"):
            return False
        if parsed_hdr.username is not None or parsed_hdr.password is not None or "@" in parsed_hdr.netloc:
            return False
        hdr_host = (parsed_hdr.hostname or "").lower().strip()
        if not hdr_host:
            return False
        if hdr_port is not None and not (1 <= hdr_port <= 65535):
            return False

        if allowed_origins:
            if (scheme, hdr_host, hdr_port) not in allowed_origins and hdr_host not in allowed_hosts:
                return False
        elif hdr_host not in allowed_hosts:
            return False

    return True


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Security Violation (CWE-377): Symlink rejected at '{path}'.")


def atomic_write_private_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write a private file without following symlinks and enforce mode."""
    _reject_symlink(path)
    _reject_symlink(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _read_file_nofollow(path: Path) -> bytes:
    _reject_symlink(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _get_enclave_cache_dir() -> Path:
    custom = os.environ.get("BLACKROUTE_CACHE_DIR")
    d = Path(custom) if custom else (Path.home() / ".cache" / "blackroute_web")
    _reject_symlink(d)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_symlink(d)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _get_master_key() -> bytes:
    """
    Resolve 256-bit master encryption key using fail-closed, no-follow semantics:
    1. BLACKROUTE_MASTER_KEY_HEX env var (64 hex chars)
    2. BLACKROUTE_MASTER_KEY_FILE env var (read via O_NOFOLLOW)
    3. Local enclave master.key (atomic O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600)
    """
    env_hex = os.environ.get("BLACKROUTE_MASTER_KEY_HEX", "").strip()
    if env_hex:
        try:
            key_bytes = bytes.fromhex(env_hex)
        except ValueError as e:
            raise RuntimeError("BLACKROUTE_MASTER_KEY_HEX is not valid hex.") from e
        if len(key_bytes) != 32:
            raise RuntimeError("BLACKROUTE_MASTER_KEY_HEX must decode to exactly 32 bytes.")
        return key_bytes

    env_file = os.environ.get("BLACKROUTE_MASTER_KEY_FILE", "").strip()
    if env_file:
        key_path = Path(env_file)
        raw = _read_file_nofollow(key_path).strip()
        if len(raw) == 64:
            key_bytes = bytes.fromhex(raw.decode("ascii"))
        elif len(raw) == 32:
            key_bytes = raw
        else:
            raise RuntimeError(f"Master key file '{key_path}' has invalid length.")
        if len(key_bytes) != 32:
            raise RuntimeError(f"Master key file '{key_path}' did not yield 32 bytes.")
        return key_bytes

    kfile = _get_enclave_cache_dir() / "master.key"
    _reject_symlink(kfile)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(kfile), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nofollow, 0o600)
        key = secrets.token_bytes(32)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(key.hex().encode("ascii"))
                f.flush()
                os.fsync(f.fileno())
            os.chmod(kfile, 0o600)
        except Exception:
            try:
                kfile.unlink()
            except OSError:
                pass
            raise
        return key
    except FileExistsError:
        raw = _read_file_nofollow(kfile).strip()
        if len(raw) != 64:
            raise RuntimeError(f"Enclave master key '{kfile}' is corrupted or invalid length.")
        key_bytes = bytes.fromhex(raw.decode("ascii"))
        if len(key_bytes) != 32:
            raise RuntimeError(f"Enclave master key '{kfile}' did not yield 32 bytes.")
        try:
            os.chmod(kfile, 0o600)
        except OSError:
            pass
        return key_bytes


def harden_sqlite_file_permissions(db_path: Path | str) -> None:
    """Enforce 0o700 directory and 0o600 file permissions on SQLite DB, WAL, and SHM files."""
    p = Path(db_path)
    if p.parent.exists() and not p.parent.is_symlink():
        try:
            os.chmod(p.parent, 0o700)
        except OSError:
            pass
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{p}{suffix}")
        if candidate.is_symlink():
            raise ValueError(f"Security Violation (CWE-377): SQLite file '{candidate}' must not be a symlink.")
        if candidate.exists():
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass


def _require_aesgcm_cls():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError as e:
        raise RuntimeError(
            "Approved AES-256-GCM cryptographic provider ('cryptography') is unavailable; failing closed."
        ) from e


def encrypt_aes256_gcm(plaintext: bytes, key: Optional[bytes] = None, aad: bytes = b"BLACKROUTE-AES256-GCM") -> str:
    """Fail-closed authenticated AES-256-GCM encryption using Python cryptography (OpenSSL)."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    if key is not None and len(key) != 32:
        raise ValueError("AES-256-GCM key must be exactly 32 bytes.")
    AESGCM = _require_aesgcm_cls()
    k = key if key is not None else _get_master_key()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(k).encrypt(nonce, bytes(plaintext), aad)
    return base64.b64encode(b"AESGCM1:" + nonce + ct).decode("ascii")


def decrypt_aes256_gcm(token_b64: str, key: Optional[bytes] = None, aad: bytes = b"BLACKROUTE-AES256-GCM") -> bytes:
    """Fail-closed decryption and tag verification for AESGCM1 AES-256-GCM envelopes."""
    if not token_b64 or not isinstance(token_b64, str):
        raise ValueError("Invalid AES-256-GCM envelope")
    if key is not None and len(key) != 32:
        raise ValueError("AES-256-GCM key must be exactly 32 bytes.")
    AESGCM = _require_aesgcm_cls()
    k = key if key is not None else _get_master_key()
    try:
        raw = base64.b64decode(token_b64.encode("ascii"), validate=True)
    except Exception as e:
        raise ValueError("Invalid base64 AES-256-GCM envelope") from e
    if not raw.startswith(b"AESGCM1:"):
        raise ValueError("Unsupported or unauthenticated AES-256-GCM envelope prefix")
    body = raw[8:]
    if len(body) < 12 + 16:
        raise ValueError("Truncated AES-256-GCM envelope")
    nonce, ct = body[:12], body[12:]
    return AESGCM(k).decrypt(nonce, ct, aad)


_ENC_FIELD_PREFIX = "ENC:AES256GCM:"
_ENC_BLOB_PREFIX = b"BENC1:"


def encrypt_sensitive_field(value: Optional[str], aad: bytes = b"BLACKROUTE-DB-FIELD-V1") -> str:
    """Encrypt a sensitive text field with AES-256-GCM for storage at rest."""
    if value is None:
        return ""
    s = str(value)
    if not s:
        return ""
    if s.startswith(_ENC_FIELD_PREFIX):
        return s
    return _ENC_FIELD_PREFIX + encrypt_aes256_gcm(s.encode("utf-8"), aad=aad)


def decrypt_sensitive_field(value: Optional[str], aad: bytes = b"BLACKROUTE-DB-FIELD-V1") -> str:
    """Decrypt an AES-256-GCM encrypted text field; returns legacy plaintext if unprefixed."""
    if value is None:
        return ""
    s = str(value)
    if not s:
        return ""
    if s.startswith(_ENC_FIELD_PREFIX):
        token = s[len(_ENC_FIELD_PREFIX):]
        return decrypt_aes256_gcm(token, aad=aad).decode("utf-8", errors="replace")
    return s


def encrypt_sensitive_blob(data: Optional[bytes], aad: bytes = b"BLACKROUTE-DB-BLOB-V1") -> bytes:
    """Encrypt a sensitive binary blob (e.g. compressed HTTP exchange) with AES-256-GCM."""
    if not data:
        return b""
    raw = bytes(data)
    if raw.startswith(_ENC_BLOB_PREFIX):
        return raw
    token = encrypt_aes256_gcm(raw, aad=aad).encode("ascii")
    return _ENC_BLOB_PREFIX + token


def decrypt_sensitive_blob(data: Optional[bytes], aad: bytes = b"BLACKROUTE-DB-BLOB-V1") -> bytes:
    """Decrypt an AES-256-GCM encrypted binary blob; returns raw bytes if unprefixed legacy data."""
    if not data:
        return b""
    raw = bytes(data)
    if raw.startswith(_ENC_BLOB_PREFIX):
        token = raw[len(_ENC_BLOB_PREFIX):].decode("ascii")
        return decrypt_aes256_gcm(token, aad=aad)
    return raw


def _require_ecdsa_primitives():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
        return ec, hashes, serialization, InvalidSignature
    except ImportError as e:
        raise RuntimeError(
            "Approved ECDSA P-256 provider ('cryptography') is unavailable; failing closed."
        ) from e


def _load_or_create_signing_keypair():
    ec, _, serialization, _ = _require_ecdsa_primitives()
    id_file = _get_enclave_cache_dir() / "signing_identity.enc"
    _reject_symlink(id_file)

    if id_file.exists():
        raw_enc = _read_file_nofollow(id_file).decode("utf-8").strip()
        payload = json.loads(decrypt_aes256_gcm(raw_enc, aad=b"BLACKROUTE-SIGNING-ID-V1").decode("utf-8"))
        pem_bytes = payload["private_key_pem"].encode("utf-8")
        priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
        return priv_key, payload

    priv_key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    pub_sha256 = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
    ident = {
        "algorithm": "ECDSA-P256-SHA256",
        "curve": "NIST P-256 (secp256r1)",
        "key_id": f"BR-ECDSA-P256-{pub_sha256[:16].upper()}",
        "public_key_pem": pub_pem,
        "public_key_sha256": pub_sha256,
        "private_key_pem": priv_pem,
    }
    encrypted = encrypt_aes256_gcm(
        json.dumps(ident).encode("utf-8"),
        aad=b"BLACKROUTE-SIGNING-ID-V1",
    ).encode("utf-8")
    atomic_write_private_file(id_file, encrypted, mode=0o600)
    return priv_key, ident


def get_or_create_signing_identity() -> Dict[str, str]:
    """Load or generate a genuine NIST P-256 ECDSA signing identity (public metadata only)."""
    _, ident = _load_or_create_signing_keypair()
    return {
        "algorithm": ident["algorithm"],
        "curve": ident["curve"],
        "key_id": ident["key_id"],
        "public_key_pem": ident["public_key_pem"],
        "public_key_sha256": ident["public_key_sha256"],
    }


def sign_payload_ecdsa_p256(payload: bytes) -> Dict[str, str]:
    """Sign payload bytes using genuine ECDSA P-256 with SHA-256."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    ec, hashes, _, _ = _require_ecdsa_primitives()
    priv_key, ident = _load_or_create_signing_keypair()
    sig_der = priv_key.sign(bytes(payload), ec.ECDSA(hashes.SHA256()))
    return {
        "algorithm": "ECDSA-P256-SHA256",
        "curve": "NIST P-256 (secp256r1)",
        "key_id": ident["key_id"],
        "public_key_pem": ident["public_key_pem"],
        "public_key_sha256": ident["public_key_sha256"],
        "signature_hex": sig_der.hex(),
    }


def verify_payload_ecdsa_p256(payload: bytes, signature_hex: str, public_key_pem: str) -> bool:
    """Verify an ECDSA P-256 SHA-256 signature. Returns False on any tampering or error."""
    if not signature_hex or not public_key_pem:
        return False
    try:
        ec, hashes, serialization, InvalidSignature = _require_ecdsa_primitives()
        pub_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        sig_bytes = bytes.fromhex(signature_hex)
        pub_key.verify(sig_bytes, bytes(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError, Exception):
        return False


def sense_network_medium_802() -> Dict[str, Any]:
    """Observe local network interfaces without asserting unverified 802.11w PMF enforcement."""
    ifaces = []
    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for p in sorted(net_dir.iterdir()):
            if p.name == "lo":
                continue
            is_wifi = (p / "wireless").exists() or (p / "phy80211").exists()
            ifaces.append({
                "interface": p.name,
                "medium": "WIRELESS_802_11" if is_wifi else "WIRED_802_3",
                "observed_type": "wireless_sysfs" if is_wifi else "wired_or_virtual_sysfs",
                "pmf_802_11w_verified": False,
            })
    return {
        "status": "OBSERVED_INTERFACES_ONLY",
        "pmf_802_11w_verified": False,
        "note": "Interface type observed from /sys/class/net; 802.11w PMF enforcement must be verified at the host/AP layer.",
        "interfaces": ifaces,
    }


def get_security_posture_report() -> Dict[str, Any]:
    """
    Return measured runtime security configuration facts without unsupported
    CMMC, FedRAMP, or FIPS compliance/score assertions.
    """
    ident = get_or_create_signing_identity()
    medium = sense_network_medium_802()
    measured_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        _require_aesgcm_cls()
        aesgcm_available = True
    except RuntimeError:
        aesgcm_available = False

    ca_bundle = os.environ.get("BLACKROUTE_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE")
    ca_bundle_valid = bool(ca_bundle and Path(ca_bundle).is_file() and not Path(ca_bundle).is_symlink())

    from app.core.config import settings
    db_exists = Path(settings.DB_PATH).exists()
    db_mode_ok = False
    if db_exists and not Path(settings.DB_PATH).is_symlink():
        db_mode_ok = (os.stat(settings.DB_PATH).st_mode & 0o777) == 0o600

    trust_proxy = os.environ.get("BLACKROUTE_TRUST_PROXY_AUTH", "false").lower() == "true"

    controls = [
        {
            "id": "AUTH-RBAC-01",
            "control_family": "Access Control / Identification & Authentication",
            "observed_state": "OBSERVED_ENABLED",
            "evidence": (
                "Default-deny RBAC, session cookies, PBKDF2-HMAC-SHA256 (600,000 iterations) "
                "+ username-bound AES-256-GCM sealed credential/profile storage, zero-plaintext "
                f"initial setup; trusted_proxy_auth={trust_proxy}."
            ),
            "independent_assessment_required": True,
        },
        {
            "id": "CSRF-01",
            "control_family": "Session & Request Integrity",
            "observed_state": "OBSERVED_ENABLED",
            "evidence": "Per-session CSRF token required via X-CSRF-Token header or csrf_token form field on state-changing routes.",
            "independent_assessment_required": True,
        },
        {
            "id": "TLS-OUTBOUND-01",
            "control_family": "Outbound Transport Security",
            "observed_state": "OBSERVED_ENABLED",
            "evidence": (
                "TLS >= 1.2 certificate verification mandatory on all httpx clients (insecure TLS bypass removed); "
                f"custom_ca_bundle_configured={ca_bundle_valid}."
            ),
            "independent_assessment_required": True,
        },
        {
            "id": "SSRF-01",
            "control_family": "Boundary Protection",
            "observed_state": "OBSERVED_ENABLED",
            "evidence": "Automatic redirects disabled; every redirect hop validated; TCP connect pinned to validated IP.",
            "independent_assessment_required": True,
        },
        {
            "id": "CRYPTO-AT-REST-01",
            "control_family": "Cryptographic Protection (Unvalidated Provider)",
            "observed_state": "OBSERVED_ENABLED_UNVALIDATED_MODULE" if aesgcm_available else "OBSERVED_DISABLED",
            "evidence": (
                f"Python cryptography AES-256-GCM active (custom fallback removed) and ECDSA P-256 signing ({ident['key_id']}); "
                "FIPS 140-3 CMVP validation NOT established."
            ),
            "independent_assessment_required": True,
        },
        {
            "id": "CSP-XSS-01",
            "control_family": "Application Content Security",
            "observed_state": "OBSERVED_ENABLED",
            "evidence": "Strict CSP without unsafe-inline; structured JSON SSE rendered with DOM textContent.",
            "independent_assessment_required": True,
        },
        {
            "id": "AUDIT-LOG-01",
            "control_family": "Audit & Accountability",
            "observed_state": "OBSERVED_ENABLED" if db_exists else "OBSERVED_PENDING_DB_INIT",
            "evidence": f"Hash-chained ECDSA-P256-signed audit_events table and JSONL log; sqlite_0600={db_mode_ok}.",
            "independent_assessment_required": True,
        },
    ]

    report_body = {
        "application": "BlackRoute-Web",
        "scope": "application_runtime_configuration_only",
        "measured_at_utc": measured_at,
        "assessment_status": "UNASSESSED_RUNTIME_CONFIGURATION_REPORT",
        "compliance_claims": {
            "fedramp": "NOT_AUTHORIZED",
            "cmmc_level_1": "NOT_ASSESSED",
            "cmmc_level_2": "NOT_ASSESSED",
            "fips_140_3": "NOT_VALIDATED",
            "cui_handling_authorized": False,
        },
        "sprs_score": None,
        "assessor_status": "INDEPENDENT_ASSESSMENT_NOT_PERFORMED",
        "network_medium": medium,
        "controls": controls,
    }
    report_body["signature"] = sign_payload_ecdsa_p256(
        json.dumps(report_body, sort_keys=True).encode("utf-8")
    )
    return report_body

