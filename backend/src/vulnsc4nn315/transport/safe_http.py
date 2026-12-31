"""Hardened Safe HTTP Transport Layer: Anti-SSRF, DNS Pinning, Read-Only, Rate Limiter, Circuit Breaker."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from vulnsc4nn315.config import PolicyConfig
from vulnsc4nn315.models import TargetTier


class SafetyViolationError(Exception):
    """Raised when an operation violates a hard architectural safety guardrail."""


class SSRFBlockedError(SafetyViolationError):
    """Raised when a URL or resolved IP hits a blocked metadata/link-local/SSRF target."""


class CircuitBreakerTrippedError(Exception):
    """Raised when the polite scanning circuit breaker halts a scan safely."""


# Hard-blocked ranges (SEC-02): cloud metadata, link-local, CGNAT, benchmarking, IETF protocol, multicast, unspecified
_HARD_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),     # CGNAT
    ipaddress.ip_network("169.254.0.0/16"),    # AWS/GCP/Azure Cloud Metadata & Link-Local
    ipaddress.ip_network("192.0.0.0/24"),      # IETF Protocol Assignments (incl. Oracle Cloud metadata 192.0.0.192)
    ipaddress.ip_network("198.18.0.0/15"),     # Network Interconnect Device Benchmarking (RFC 2544)
    ipaddress.ip_network("224.0.0.0/4"),       # Multicast
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved
    ipaddress.ip_network("fe80::/10"),         # IPv6 Link-Local
    ipaddress.ip_network("ff00::/8"),          # IPv6 Multicast
    ipaddress.ip_network("fd00:ec2::254/128"), # AWS IPv6 Metadata
    ipaddress.ip_network("64:ff9b:1::/48"),    # NAT64 Local-Use Prefix (RFC 8215)
    ipaddress.ip_network("100::/64"),          # IPv6 Discard-Only (RFC 6666)
]

_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")

_PRIVATE_LAN_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
]

_LOOPBACK_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]


@dataclass(frozen=True)
class CanonicalTarget:
    canonical_url: str
    canonical_origin: str
    scheme: str
    host: str
    port: int
    path: str
    resolved_ips: tuple[str, ...]
    pinned_ip: str
    tier: TargetTier


@dataclass
class SafeHTTPResponse:
    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    multi_headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: int
    redirect_chain: list[str] = field(default_factory=list)
    truncated: bool = False
    http_version: str = "HTTP/1.1"

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


def canonicalize_url(raw_url: str) -> tuple[str, str, str, int, str]:
    """Validate RFC 3986 HTTP(S) URL strictly and return (url, origin, scheme, host, port, path)."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise SafetyViolationError("URL tidak boleh kosong.")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SafetyViolationError(
            f"Skema URL '{scheme}://' ditolak. Hanya 'http://' dan 'https://' yang diizinkan."
        )
    if parts.username or parts.password:
        raise SafetyViolationError("URL tidak boleh mengandung kredensial (user:pass@host).")

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SafetyViolationError("Hostname target tidak valid.")

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SafetyViolationError("Port pada URL tidak valid.") from exc
    if not (1 <= port <= 65535):
        raise SafetyViolationError("Port berada di luar rentang 1–65535.")

    path = parts.path or "/"
    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    host_display = f"[{host}]" if ":" in host else host
    netloc = host_display if is_default_port else f"{host_display}:{port}"
    canonical_origin = f"{scheme}://{netloc}"
    canonical_url = urlunsplit((scheme, netloc, path, parts.query, ""))
    return canonical_url, canonical_origin, scheme, host, port, path


def classify_ip(ip_str: str) -> TargetTier:
    """Classify an IP address and enforce SEC-02 hard SSRF blocklist."""
    ip = ipaddress.ip_address(ip_str)

    # Unwrap IPv6 transition mechanisms that embed an IPv4 address (IPv4-mapped, 6to4, NAT64, Teredo)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ip = ip.sixtofour
        elif ip in _NAT64_WELL_KNOWN_NET:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip.teredo:
            # Validate both Teredo server and client embedded IPv4 addresses
            for embedded in ip.teredo:
                classify_ip(str(embedded))
            raise SSRFBlockedError(f"Alamat IP Teredo '{ip}' ditolak oleh kebijakan Anti-SSRF.")

    for net in _HARD_BLOCKED_NETWORKS:
        if ip in net:
            raise SSRFBlockedError(
                f"Alamat IP '{ip}' termasuk rentang terlarang (cloud metadata/link-local/reserved)."
            )
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise SSRFBlockedError(f"Alamat IP '{ip}' ditolak oleh kebijakan Anti-SSRF.")

    for net in _LOOPBACK_NETWORKS:
        if ip in net:
            return TargetTier.TIER1_LOCAL
    for net in _PRIVATE_LAN_NETWORKS:
        if ip in net:
            return TargetTier.TIER2_PRIVATE_LAN

    # Reject any remaining non-global IP (e.g. documentation, reserved, special-purpose ranges)
    if not ip.is_global:
        raise SSRFBlockedError(
            f"Alamat IP '{ip}' bukan alamat publik global dan ditolak oleh kebijakan Anti-SSRF."
        )
    return TargetTier.TIER3_PUBLIC


def resolve_and_pin_target(raw_url: str) -> CanonicalTarget:
    """Canonicalize URL, resolve DNS, check all IPs against Anti-SSRF, and pin the IP (SEC-03)."""
    canonical_url, canonical_origin, scheme, host, port, path = canonicalize_url(raw_url)

    # Check if host is directly an IP literal
    resolved_ips: list[str] = []
    try:
        ipaddress.ip_address(host)
        resolved_ips = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SafetyViolationError(f"Gagal meresolusi DNS untuk host '{host}': {exc}") from exc
        seen: set[str] = set()
        for info in infos:
            ip_val = info[4][0]
            if ip_val not in seen:
                seen.add(ip_val)
                resolved_ips.append(ip_val)

    if not resolved_ips:
        raise SafetyViolationError(f"Tidak ada alamat IP yang valid untuk host '{host}'.")

    # Classify ALL resolved IPs — any blocked IP fails the whole resolution (SEC-02/SEC-03)
    tiers = [classify_ip(ip_val) for ip_val in resolved_ips]

    # Strictest tier classification:
    # If any IP is loopback -> TIER1_LOCAL only if host itself is localhost/loopback;
    # prevents public DNS A-record pointing to 127.0.0.1 from sneaking as Tier 1!
    is_loopback_name = host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost")
    if TargetTier.TIER1_LOCAL in tiers and not is_loopback_name:
        raise SSRFBlockedError(
            f"Host eksternal '{host}' meresolusi ke alamat loopback ({resolved_ips[0]}). Diblokir oleh Anti-SSRF."
        )
    if TargetTier.TIER2_PRIVATE_LAN in tiers and TargetTier.TIER3_PUBLIC in tiers:
        raise SSRFBlockedError(
            f"Host '{host}' meresolusi ke campuran IP publik dan privat. Diblokir oleh Anti-SSRF."
        )

    tier = tiers[0]
    return CanonicalTarget(
        canonical_url=canonical_url,
        canonical_origin=canonical_origin,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        resolved_ips=tuple(resolved_ips),
        pinned_ip=resolved_ips[0],
        tier=tier,
    )


async def resolve_and_pin_target_async(raw_url: str) -> CanonicalTarget:
    """Non-blocking async wrapper around resolve_and_pin_target (offloads socket.getaddrinfo)."""
    return await asyncio.to_thread(resolve_and_pin_target, raw_url)


class _AsyncRateLimiter:
    """Polite token-bucket rate limiter."""

    def __init__(self, rps: float) -> None:
        self._interval = 1.0 / max(rps, 0.2)
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait_for = self._interval - (now - self._last)
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._last = time.monotonic()


class SafeHTTPTransport:
    """Read-only, rate-limited, SSRF-hardened, streaming-capped HTTP transport."""

    _WAF_CAPTCHA_MARKERS = (
        "cf-challenge-running",
        "g-recaptcha",
        "h-captcha",
        "turnstile",
        "verify you are human",
        "attention required! | cloudflare",
    )

    def __init__(
        self,
        policy: PolicyConfig,
        allowed_host: str,
        allowed_tier: TargetTier,
        rps: float | None = None,
        verify_tls: bool = True,
    ) -> None:
        self.policy = policy
        self.allowed_host = allowed_host.lower()
        self.allowed_tier = allowed_tier
        effective_rps = min(rps or policy.default_rps, policy.hard_max_rps)
        # Localhost can run slightly faster while staying below hard cap
        if allowed_tier == TargetTier.TIER1_LOCAL and rps is None:
            effective_rps = min(4.0, policy.hard_max_rps)
        self._limiter = _AsyncRateLimiter(effective_rps)
        self._sem = asyncio.Semaphore(policy.default_concurrency)
        self._verify_tls = verify_tls
        self.requests_sent = 0
        self._rate_limit_hits = 0
        self._consecutive_timeouts = 0
        self._halted_reason: str | None = None
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    @property
    def halted_reason(self) -> str | None:
        return self._halted_reason

    def _check_circuit(self) -> None:
        if self._cancelled:
            raise CircuitBreakerTrippedError("Pemindaian dibatalkan oleh pengguna.")
        if self._halted_reason:
            raise CircuitBreakerTrippedError(self._halted_reason)

    async def request(
        self,
        method: str,
        url: str,
        extra_headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        allow_cross_host_redirect: bool = False,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> SafeHTTPResponse:
        self._check_circuit()

        method_u = method.upper()
        if method_u not in self.policy.allowed_methods:
            raise SafetyViolationError(
                f"Metode HTTP '{method_u}' DILARANG oleh kontrak Safe-by-Design (hanya GET/HEAD/OPTIONS)."
            )

        byte_cap = min(max_bytes or self.policy.max_response_bytes, self.policy.max_response_bytes)
        req_timeout = (
            min(float(timeout), self.policy.request_timeout_seconds)
            if timeout is not None
            else self.policy.request_timeout_seconds
        )
        current_url = url
        redirect_chain: list[str] = []

        for hop in range(self.policy.max_redirects + 1):
            self._check_circuit()
            target = await resolve_and_pin_target_async(current_url)

            # Enforce scope locking (host must remain within authorized host unless explicitly allowed)
            if not allow_cross_host_redirect and target.host != self.allowed_host:
                raise SafetyViolationError(
                    f"Scope Lock Violation: permintaan ke '{target.host}' di luar host terotorisasi '{self.allowed_host}'."
                )

            # Prevent SSRF escalation on redirect (e.g., Public -> Private LAN / Loopback)
            if self.allowed_tier == TargetTier.TIER3_PUBLIC and target.tier != TargetTier.TIER3_PUBLIC:
                raise SSRFBlockedError(
                    f"Redirect ke jaringan internal/lokal ({target.pinned_ip}) diblokir oleh Anti-SSRF."
                )

            headers = {
                "User-Agent": self.policy.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.8,id;q=0.6",
            }
            if extra_headers:
                for hk, hv in extra_headers.items():
                    if hk.lower() != "user-agent":  # User-Agent is non-spoofable
                        headers[hk] = hv

            await self._limiter.acquire()
            async with self._sem:
                self.requests_sent += 1
                start_t = time.monotonic()
                try:
                    resp = await self._single_pinned_request(
                        method_u, target, headers, byte_cap, req_timeout
                    )
                    self._consecutive_timeouts = 0
                except httpx.TimeoutException as exc:
                    self._consecutive_timeouts += 1
                    if self._consecutive_timeouts >= self.policy.max_consecutive_timeouts:
                        self._halted_reason = (
                            f"Circuit Breaker aktif: {self._consecutive_timeouts} timeout beruntun."
                        )
                        raise CircuitBreakerTrippedError(self._halted_reason) from exc
                    raise
                elapsed_ms = int((time.monotonic() - start_t) * 1000)

            # Check polite circuit breaker triggers
            if resp.status_code in {429, 503}:
                self._rate_limit_hits += 1
                if self._rate_limit_hits >= self.policy.max_rate_limit_responses:
                    self._halted_reason = (
                        f"Circuit Breaker aktif: target merespons HTTP {resp.status_code} "
                        f"sebanyak {self._rate_limit_hits}x (menghormati stabilitas target)."
                    )
                    raise CircuitBreakerTrippedError(self._halted_reason)

            if self.policy.halt_on_captcha_or_waf and resp.status_code in {403, 429, 503}:
                sample = resp.text[:4096].lower()
                if any(marker in sample for marker in self._WAF_CAPTCHA_MARKERS):
                    self._halted_reason = (
                        "Circuit Breaker aktif: terdeteksi tantangan CAPTCHA / blokir WAF. "
                        "Pemindaian dihentikan secara sopan tanpa mencoba bypass."
                    )
                    raise CircuitBreakerTrippedError(self._halted_reason)

            resp.elapsed_ms = elapsed_ms
            resp.redirect_chain = redirect_chain

            if follow_redirects and resp.status_code in {301, 302, 303, 307, 308}:
                loc = resp.headers.get("location")
                if not loc:
                    return resp
                next_url = urljoin(target.canonical_url, loc)
                redirect_chain.append(target.canonical_url)
                if hop == self.policy.max_redirects:
                    return resp
                current_url = next_url
                continue

            return resp

        raise SafetyViolationError("Melebihi batas maksimum redirect.")

    async def _single_pinned_request(
        self,
        method: str,
        target: CanonicalTarget,
        headers: dict[str, str],
        byte_cap: int,
        timeout_seconds: float | None = None,
    ) -> SafeHTTPResponse:
        """Perform one read-only HTTP request connecting directly to the pinned IP (SEC-03)."""
        is_default_port = (target.scheme == "http" and target.port == 80) or (
            target.scheme == "https" and target.port == 443
        )
        host_header = target.host if is_default_port else f"{target.host}:{target.port}"
        req_headers = dict(headers)
        req_headers.setdefault("Host", host_header)

        # Connect directly to pinned IP while preserving TLS SNI & Host header
        pinned_host_fmt = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
        pinned_netloc = f"{pinned_host_fmt}:{target.port}"
        parts = urlsplit(target.canonical_url)
        pinned_url = urlunsplit((target.scheme, pinned_netloc, parts.path, parts.query, ""))

        extensions: dict[str, Any] = {}
        if target.scheme == "https":
            extensions["sni_hostname"] = target.host.encode("ascii")

        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self.policy.request_timeout_seconds
        )
        timeout = httpx.Timeout(effective_timeout)
        async with httpx.AsyncClient(
            verify=self._verify_tls,
            follow_redirects=False,
            timeout=timeout,
            http2=False,
        ) as client:
            async with client.stream(
                method, pinned_url, headers=req_headers, extensions=extensions
            ) as response:
                chunks: list[bytes] = []
                total = 0
                truncated = False
                if method != "HEAD":
                    async for chunk in response.aiter_bytes(chunk_size=16384):
                        remaining = byte_cap - total
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)

                multi_headers = [(k, v) for k, v in response.headers.multi_items()]
                lower_headers = {k.lower(): v for k, v in response.headers.items()}
                return SafeHTTPResponse(
                    url=target.canonical_url,
                    final_url=target.canonical_url,
                    status_code=response.status_code,
                    headers=lower_headers,
                    multi_headers=multi_headers,
                    body=b"".join(chunks),
                    elapsed_ms=0,
                    truncated=truncated,
                    http_version=response.http_version or "HTTP/1.1",
                )
