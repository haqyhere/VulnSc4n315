"""Central configuration and safety policy loader for VulnSc4nn315."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def resolve_project_root() -> Path:
    """Resolve the VULNS4N315 project root directory."""
    env_root = os.environ.get("VULNSC4NN315_ROOT")
    if env_root:
        return Path(env_root).resolve()
    # backend/src/vulnsc4nn315/config.py -> parents[3] is VULNS4N315/
    return Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class ProfileLimits:
    max_pages: int
    max_depth: int
    enable_safe_active_hygiene: bool
    respect_robots_txt: bool = True


@dataclass(frozen=True)
class PolicyConfig:
    host: str = "127.0.0.1"
    port: int = 8315
    data_dir: Path = field(default_factory=lambda: resolve_project_root() / "data")
    require_roe_acceptance: bool = True
    verification_ttl_hours: int = 24
    max_verification_ttl_hours: int = 168
    allow_internal_lan: bool = False
    allow_signed_offline_auth: bool = False

    # Hard transport guardrails
    user_agent: str = "VulnSc4nn315/1.0 (+local-defensive-auditor; non-intrusive)"
    allowed_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")
    request_timeout_seconds: float = 10.0
    max_redirects: int = 5
    max_response_bytes: int = 2 * 1024 * 1024
    default_rps: float = 1.5
    hard_max_rps: float = 5.0
    default_concurrency: int = 2
    hard_max_concurrency: int = 4
    max_rate_limit_responses: int = 2
    max_consecutive_timeouts: int = 5
    halt_on_captcha_or_waf: bool = True

    profiles: dict[str, ProfileLimits] = field(
        default_factory=lambda: {
            "quick": ProfileLimits(1, 0, False, True),
            "standard": ProfileLimits(20, 2, True, True),
            "deep": ProfileLimits(50, 3, True, True),
        }
    )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vulnsc4nn315.db"


def load_policy(policy_path: Path | None = None) -> PolicyConfig:
    """Load policy YAML while enforcing non-negotiable architectural safety ceilings."""
    root = resolve_project_root()
    candidates = [
        policy_path,
        root / "config" / "policy.yaml",
        root / "config" / "policy.default.yaml",
    ]
    raw: dict[str, Any] = {}
    for candidate in candidates:
        if candidate and candidate.exists():
            with candidate.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh)
                if isinstance(loaded, dict):
                    raw = loaded
            break

    srv = raw.get("server", {})
    auth = raw.get("authorization", {})
    trn = raw.get("transport", {})
    cb = trn.get("circuit_breaker", {})
    profs_raw = raw.get("profiles", {})

    # SEC-01: Enforce loopback-only binding on host machines; allow 0.0.0.0 only via explicit container env
    # (host port publishing in Docker must still bind to 127.0.0.1:8315:8315)
    container_bind_all = os.environ.get("VULNSC4NN315_CONTAINER_BIND_ALL", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    host = str(srv.get("host", "127.0.0.1"))
    if container_bind_all:
        host = "0.0.0.0"
    elif host not in {"127.0.0.1", "localhost", "::1"}:
        host = "127.0.0.1"

    port = int(os.environ.get("VULNSC4NN315_PORT", srv.get("port", 8315)))
    data_dir_cfg = os.environ.get("VULNSC4NN315_DATA_DIR", srv.get("data_dir", "data"))
    data_dir = Path(data_dir_cfg)
    if not data_dir.is_absolute():
        data_dir = (root / data_dir).resolve()

    # Enforce hard safety caps regardless of config tampering
    timeout = min(float(trn.get("request_timeout_seconds", 10.0)), 15.0)
    max_redirects = min(int(trn.get("max_redirects", 5)), 5)
    max_resp_bytes = min(int(trn.get("max_response_bytes", 2 * 1024 * 1024)), 5 * 1024 * 1024)
    default_rps = min(max(float(trn.get("default_rps", 1.5)), 0.2), 5.0)
    default_conc = min(max(int(trn.get("default_concurrency", 2)), 1), 4)

    # Read-only HTTP methods are immutable red lines
    allowed_methods = ("GET", "HEAD", "OPTIONS")

    profiles: dict[str, ProfileLimits] = {}
    defaults = {
        "quick": (1, 0, False, True),
        "standard": (20, 2, True, True),
        "deep": (50, 3, True, True),
    }
    for name, (d_pages, d_depth, d_hyg, d_robots) in defaults.items():
        p = profs_raw.get(name, {})
        profiles[name] = ProfileLimits(
            max_pages=min(max(int(p.get("max_pages", d_pages)), 1), 50),
            max_depth=min(max(int(p.get("max_depth", d_depth)), 0), 3),
            enable_safe_active_hygiene=bool(p.get("enable_safe_active_hygiene", d_hyg)),
            respect_robots_txt=bool(p.get("respect_robots_txt", d_robots)),
        )

    return PolicyConfig(
        host=host,
        port=port,
        data_dir=data_dir,
        require_roe_acceptance=True,
        verification_ttl_hours=min(int(auth.get("verification_ttl_hours", 24)), 168),
        max_verification_ttl_hours=168,
        allow_internal_lan=bool(auth.get("allow_internal_lan", False)),
        allow_signed_offline_auth=bool(auth.get("allow_signed_offline_auth", False)),
        user_agent=str(
            trn.get("user_agent", "VulnSc4nn315/1.0 (+local-defensive-auditor; non-intrusive)")
        ),
        allowed_methods=allowed_methods,
        request_timeout_seconds=timeout,
        max_redirects=max_redirects,
        max_response_bytes=max_resp_bytes,
        default_rps=default_rps,
        hard_max_rps=5.0,
        default_concurrency=default_conc,
        hard_max_concurrency=4,
        max_rate_limit_responses=max(1, int(cb.get("max_rate_limit_responses", 2))),
        max_consecutive_timeouts=max(1, int(cb.get("max_consecutive_timeouts", 5))),
        halt_on_captcha_or_waf=True,
        profiles=profiles,
    )
