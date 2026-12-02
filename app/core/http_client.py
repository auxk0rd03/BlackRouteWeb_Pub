import ipaddress
import os
import socket
import ssl
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpcore
import httpx
from httpcore._backends.anyio import AnyIOBackend

from app.core.config import settings
from app.core.security import (
    _CLOUD_METADATA_HOSTS,
    is_prohibited_ip,
    resolve_and_validate_url,
)


def build_strict_ssl_context() -> ssl.SSLContext:
    """
    Build a strict TLS >= 1.2 SSLContext with mandatory certificate and hostname verification.
    Uses BLACKROUTE_CA_BUNDLE / SSL_CERT_FILE if configured, otherwise the platform trust store.
    """
    ca_bundle = (
        os.environ.get("BLACKROUTE_CA_BUNDLE")
        or settings.CA_BUNDLE_PATH
        or os.environ.get("SSL_CERT_FILE")
    )
    if ca_bundle:
        ca_path = Path(ca_bundle)
        if ca_path.is_symlink():
            raise ValueError(f"Security Violation (CWE-377): CA bundle '{ca_path}' must not be a symlink.")
        if not ca_path.is_file():
            raise ValueError(f"Configured CA bundle '{ca_path}' does not exist.")
        ctx = ssl.create_default_context(cafile=str(ca_path))
    else:
        ctx = ssl.create_default_context()

    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


class SSRFProtectedBackend(httpcore.AsyncNetworkBackend):
    """
    Custom httpcore network backend that resolves DNS immediately before connect_tcp,
    rejects prohibited/metadata IPs, and pins the TCP connection to the validated IP literal
    while preserving the original hostname for TLS SNI & certificate verification.
    """

    def __init__(self, allow_local_staging: bool = False) -> None:
        self.allow_local_staging = allow_local_staging
        self._inner = AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Any] = None,
    ) -> httpcore.AsyncNetworkStream:
        clean_host = (host or "").strip().strip("[]")
        if not clean_host or clean_host.lower().rstrip(".") in _CLOUD_METADATA_HOSTS:
            raise httpcore.ConnectError(f"SSRF blocked prohibited host '{host}'.")

        pinned_ip: Optional[str] = None
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            rejection = is_prohibited_ip(str(ip_obj), allow_local_staging=self.allow_local_staging)
            if rejection:
                raise httpcore.ConnectError(rejection)
            pinned_ip = str(ip_obj)
        except ValueError:
            try:
                addr_info = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as e:
                raise httpcore.ConnectError(f"DNS resolution failed for '{clean_host}': {e}") from e

            for item in addr_info:
                candidate = item[4][0].split("%", 1)[0]
                rejection = is_prohibited_ip(candidate, allow_local_staging=self.allow_local_staging)
                if rejection:
                    raise httpcore.ConnectError(rejection)
                if pinned_ip is None:
                    pinned_ip = candidate

        if not pinned_ip:
            raise httpcore.ConnectError(f"No permitted IP resolved for '{clean_host}'.")

        return await self._inner.connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,
        socket_options: Optional[Any] = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix domain sockets are disabled for outbound scan requests.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class SSRFProtectedTransport(httpx.AsyncHTTPTransport):
    """httpx AsyncHTTPTransport wired to SSRFProtectedBackend and strict TLS."""

    def __init__(
        self,
        ssl_ctx: ssl.SSLContext,
        allow_local_staging: bool = False,
        limits: httpx.Limits = httpx.Limits(max_connections=100, max_keepalive_connections=20),
    ) -> None:
        super().__init__(verify=ssl_ctx, trust_env=False, limits=limits)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_ctx,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=False,
            network_backend=SSRFProtectedBackend(allow_local_staging=allow_local_staging),
        )


def create_safe_async_client(
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 12.0,
    allow_local_staging: bool = False,
) -> httpx.AsyncClient:
    """
    Create an outbound httpx.AsyncClient with mandatory TLS certificate validation,
    disabled automatic redirects, disabled proxy env inheritance, and IP-pinned SSRF checks.
    """
    ssl_ctx = build_strict_ssl_context()
    transport = SSRFProtectedTransport(ssl_ctx=ssl_ctx, allow_local_staging=allow_local_staging)
    return httpx.AsyncClient(
        headers=headers,
        transport=transport,
        follow_redirects=False,
        trust_env=False,
        timeout=timeout,
    )


def _same_origin(url_a: str, url_b: str) -> bool:
    pa = urllib.parse.urlparse(url_a)
    pb = urllib.parse.urlparse(url_b)
    port_a = pa.port or (443 if pa.scheme == "https" else 80)
    port_b = pb.port or (443 if pb.scheme == "https" else 80)
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and (pa.hostname or "").lower() == (pb.hostname or "").lower()
        and port_a == port_b
    )


async def safe_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    allow_local_staging: bool = False,
    max_redirects: int = 5,
    **kwargs: Any,
) -> httpx.Response:
    """
    Execute an HTTP request validating the initial URL and every redirect hop against SSRF.
    Strips Authorization/Cookie headers across cross-origin redirects.
    """
    curr_method = method.upper().strip()
    curr_url, _ = resolve_and_validate_url(url, allow_local_staging=allow_local_staging)
    hop_kwargs = dict(kwargs)
    hop_kwargs.pop("follow_redirects", None)
    history: List[httpx.Response] = []

    for _ in range(max_redirects + 1):
        resp = await client.request(curr_method, curr_url, follow_redirects=False, **hop_kwargs)
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location")
            if not location:
                resp.history = history
                return resp

            next_url_raw = urllib.parse.urljoin(curr_url, location.strip())
            next_url, _ = resolve_and_validate_url(next_url_raw, allow_local_staging=allow_local_staging)
            history.append(resp)

            if not _same_origin(curr_url, next_url):
                req_hdrs = hop_kwargs.get("headers")
                if isinstance(req_hdrs, dict):
                    cleaned = {
                        k: v for k, v in req_hdrs.items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                    }
                    hop_kwargs["headers"] = cleaned

            if resp.status_code == 303 or (resp.status_code in (301, 302) and curr_method == "POST"):
                curr_method = "GET"
                hop_kwargs.pop("json", None)
                hop_kwargs.pop("data", None)
                hop_kwargs.pop("content", None)

            curr_url = next_url
            continue

        resp.history = history
        return resp

    raise ValueError(f"Exceeded maximum safe redirect hops ({max_redirects}) for '{url}'.")
