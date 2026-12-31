"""Bounded Safe Same-Origin Crawler (Collect-Once, Analyze-Many Architecture)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

from vulnsc4nn315.config import ProfileLimits
from vulnsc4nn315.scoring.redactor import redact_headers
from vulnsc4nn315.transport.safe_http import (
    CanonicalTarget,
    CircuitBreakerTrippedError,
    SafeHTTPResponse,
    SafeHTTPTransport,
)

_SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar", ".exe", ".dmg",
)


@dataclass
class CrawledArtifact:
    url: str
    response: SafeHTTPResponse
    redacted_headers: dict[str, str | list[str]]
    is_html: bool


@dataclass
class CollectedArtifacts:
    target: CanonicalTarget
    root_response: SafeHTTPResponse | None = None
    pages: list[CrawledArtifact] = field(default_factory=list)
    robots_txt: str | None = None
    robots_status: int | None = None
    security_txt: str | None = None
    security_txt_status: int | None = None
    security_txt_url: str | None = None
    discovered_graphql_paths: set[str] = field(default_factory=set)


async def collect_site_artifacts(
    target: CanonicalTarget,
    transport: SafeHTTPTransport,
    limits: ProfileLimits,
    progress_cb=None,
) -> CollectedArtifacts:
    """Collect robots.txt, security.txt, and bounded same-origin pages politely."""
    artifacts = CollectedArtifacts(target=target)

    # 1. Fetch robots.txt passively
    rp: RobotFileParser | None = None
    try:
        robots_resp = await transport.request(
            "GET", f"{target.canonical_origin}/robots.txt", follow_redirects=True, max_bytes=131072
        )
        artifacts.robots_status = robots_resp.status_code
        if robots_resp.status_code == 200 and "html" not in robots_resp.content_type.lower():
            artifacts.robots_txt = robots_resp.text
            rp = RobotFileParser()
            rp.parse(robots_resp.text.splitlines())
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # 2. Fetch /.well-known/security.txt (RFC 9116)
    for sec_path in ("/.well-known/security.txt", "/security.txt"):
        try:
            sec_url = f"{target.canonical_origin}{sec_path}"
            sec_resp = await transport.request("GET", sec_url, follow_redirects=True, max_bytes=65536)
            if sec_resp.status_code == 200 and "html" not in sec_resp.content_type.lower():
                artifacts.security_txt = sec_resp.text
                artifacts.security_txt_status = 200
                artifacts.security_txt_url = sec_url
                break
            elif artifacts.security_txt_status is None:
                artifacts.security_txt_status = sec_resp.status_code
                artifacts.security_txt_url = sec_url
        except CircuitBreakerTrippedError:
            raise
        except Exception:
            pass

    # 3. Bounded BFS Same-Origin Crawl
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(target.canonical_url, 0)])

    while queue and len(artifacts.pages) < limits.max_pages:
        url, depth = queue.popleft()
        norm_url = _normalize_crawl_url(url)
        if norm_url in visited:
            continue
        visited.add(norm_url)

        if depth > 0 and limits.respect_robots_txt and rp is not None:
            try:
                if not rp.can_fetch(transport.policy.user_agent, norm_url):
                    continue
            except Exception:
                pass

        try:
            resp = await transport.request("GET", norm_url, follow_redirects=True)
        except CircuitBreakerTrippedError:
            raise
        except Exception:
            continue

        is_html = "text/html" in resp.content_type.lower() or "application/xhtml" in resp.content_type.lower()
        page_art = CrawledArtifact(
            url=resp.final_url,
            response=resp,
            redacted_headers=redact_headers(resp.multi_headers),
            is_html=is_html,
        )
        artifacts.pages.append(page_art)
        if artifacts.root_response is None:
            artifacts.root_response = resp

        if progress_cb:
            await progress_cb(
                "crawl_page",
                {
                    "url": resp.final_url,
                    "status_code": resp.status_code,
                    "pages_inspected": len(artifacts.pages),
                    "requests_sent": transport.requests_sent,
                },
            )

        if is_html and depth < limits.max_depth:
            _extract_same_origin_links(resp.final_url, resp.text, target.host, depth, visited, queue, artifacts)

    return artifacts


def _normalize_crawl_url(url: str) -> str:
    p = urlsplit(url)
    path = p.path or "/"
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))


def _extract_same_origin_links(
    base_url: str,
    html: str,
    allowed_host: str,
    depth: int,
    visited: set[str],
    queue: deque[tuple[str, int]],
    artifacts: CollectedArtifacts,
) -> None:
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return

    # Passively note any GraphQL endpoint references in HTML/inline script text
    if "/graphql" in html:
        artifacts.discovered_graphql_paths.add("/graphql")

    for tag in soup.find_all("a", href=True):
        href = str(tag.get("href", "")).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        joined = urljoin(base_url, href)
        parts = urlsplit(joined)
        if parts.scheme.lower() not in {"http", "https"}:
            continue
        if (parts.hostname or "").lower() != allowed_host:
            continue
        if parts.path.lower().endswith(_SKIP_EXTENSIONS):
            continue
        norm = _normalize_crawl_url(joined)
        if norm not in visited and len(queue) < 200:
            queue.append((norm, depth + 1))
