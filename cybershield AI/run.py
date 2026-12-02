"""Entrypoint to launch CYBERSHIELD AI locally."""

from __future__ import annotations

import argparse

from cybershield.api_server import CyberShieldService, create_http_server
from cybershield.config import settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CYBERSHIELD AI prototype server.")
    parser.add_argument("--host", default=settings.host, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=settings.port, help="Bind port (default: 8000)")
    parser.add_argument("--no-seed", action="store_true", help="Do not seed initial demo incident")
    args = parser.parse_args()

    service = CyberShieldService()
    if not args.no_seed:
        service.seed_demo_if_empty()

    health = service.health()
    server = create_http_server(service=service, host=args.host, port=args.port)
    print(
        f"CYBERSHIELD AI running at http://{args.host}:{args.port} "
        f"[Orchestrator: {health['orchestrator_engine']} | Reasoning: {health['gemini_mode']}]"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CYBERSHIELD AI.")
        server.shutdown()


if __name__ == "__main__":
    main()
