"""Single-command entrypoint for VulnSc4nn315 Local Web Server (127.0.0.1:8315)."""

from __future__ import annotations

import uvicorn

from vulnsc4nn315 import __version__
from vulnsc4nn315.api.app import create_app
from vulnsc4nn315.config import load_policy


def cli_main() -> None:
    policy = load_policy()
    app = create_app(policy)
    print(f"============================================================")
    print(f"  VulnSc4nn315 v{__version__} — Safe Local Web Vulnerability Auditor")
    print(f"  Local Web UI : http://{policy.host}:{policy.port}")
    print(f"  Safety Mode  : NON-INTRUSIVE READ-ONLY + 3-TIER AUTH GATE")
    print(f"============================================================")
    uvicorn.run(app, host=policy.host, port=policy.port, log_level="info")


if __name__ == "__main__":
    cli_main()
